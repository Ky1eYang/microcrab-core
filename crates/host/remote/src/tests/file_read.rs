use super::{RemoteHost, descriptor, next_request};
use crate::NativeFileReadRoute;
use microcrab_host_api::{ErrorCategory, HostError, OpContext, filesystem::FsApi};
use microcrab_host_protocol::{
    FILE_READ_V1, FileReadPart, FileReadReply, FileReadRequest, HostFrame,
};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{self, AsyncReadExt},
    sync::mpsc,
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

fn attach(
    host: &Arc<RemoteHost>,
    generation: u64,
) -> (mpsc::Receiver<HostFrame>, CancellationToken) {
    let (outbound, peer) = mpsc::channel(16);
    let carrier_stop = CancellationToken::new();
    host.attach_route_with_native_capabilities(
        outbound,
        generation,
        format!("lease-{generation}"),
        "instance-1".into(),
        None,
        (false, false),
        (false, false),
        Some(NativeFileReadRoute {
            version: FILE_READ_V1,
            carrier_stop: carrier_stop.clone(),
        }),
    )
    .unwrap();
    (peer, carrier_stop)
}

async fn request(
    peer: &mut mpsc::Receiver<HostFrame>,
    generation: u64,
    expected: FileReadRequest,
) -> [u8; 16] {
    let HostFrame::FileReadRequest {
        read_id,
        lease_generation,
        request,
    } = tokio::time::timeout(Duration::from_secs(2), next_request(peer))
        .await
        .unwrap()
    else {
        panic!("expected a native file read request");
    };
    assert_ne!(read_id, [0; 16]);
    assert_eq!(lease_generation, format!("lease-{generation}"));
    assert_eq!(request, expected);
    read_id
}

fn reply(host: &RemoteHost, read_id: [u8; 16], reply: FileReadReply) {
    host.receive(
        1,
        HostFrame::FileReadReply {
            read_id,
            lease_generation: "lease-1".into(),
            reply,
        },
    )
    .unwrap();
}

fn start(host: &Arc<RemoteHost>, ctx: OpContext) -> JoinHandle<Result<(), HostError>> {
    let host = host.clone();
    tokio::spawn(async move {
        host.read_file_into(&ctx, Path::new("ordinary"), &mut io::sink())
            .await
    })
}

async fn open(peer: &mut mpsc::Receiver<HostFrame>) -> [u8; 16] {
    request(
        peer,
        1,
        FileReadRequest::Open {
            path: "ordinary".into(),
        },
    )
    .await
}

#[tokio::test]
async fn writes_each_part_before_next_pull_and_waits_for_retirement_after_eof() {
    let host = RemoteHost::new(descriptor()).unwrap();
    let (mut peer, carrier) = attach(&host, 1);
    assert!(host.supports_file_read());
    let (mut reader, mut writer) = io::duplex(1);
    let reader_host = host.clone();
    let read = tokio::spawn(async move {
        reader_host
            .read_file_into(&OpContext::default(), Path::new("ordinary"), &mut writer)
            .await
    });
    let id = open(&mut peer).await;
    reply(&host, id, FileReadReply::Opened(Ok(())));
    assert_eq!(
        request(&mut peer, 1, FileReadRequest::Pull { offset: 0 }).await,
        id
    );
    reply(
        &host,
        id,
        FileReadReply::Pulled {
            offset: 0,
            result: Ok(FileReadPart::Data(b"abcdef".to_vec())),
        },
    );
    assert_eq!(reader.read_u8().await.unwrap(), b'a');
    while let Ok(frame) = peer.try_recv() {
        assert!(matches!(frame, HostFrame::Ping { .. }));
    }
    let mut rest = [0; 5];
    reader.read_exact(&mut rest).await.unwrap();
    assert_eq!(&rest, b"bcdef");
    assert_eq!(
        request(&mut peer, 1, FileReadRequest::Pull { offset: 6 }).await,
        id
    );
    reply(
        &host,
        id,
        FileReadReply::Pulled {
            offset: 6,
            result: Ok(FileReadPart::Eof),
        },
    );
    assert_eq!(request(&mut peer, 1, FileReadRequest::Retire).await, id);
    assert!(!read.is_finished());
    reply(&host, id, FileReadReply::Retired);
    read.await.unwrap().unwrap();
    assert!(!carrier.is_cancelled());
}

#[tokio::test]
async fn dropping_an_unobserved_open_retires_its_identity_and_accepts_the_late_open_reply() {
    let host = RemoteHost::new(descriptor()).unwrap();
    let (mut peer, carrier) = attach(&host, 1);
    let abandoned = start(&host, OpContext::default());
    let id = open(&mut peer).await;
    abandoned.abort();
    assert!(abandoned.await.unwrap_err().is_cancelled());
    assert_eq!(request(&mut peer, 1, FileReadRequest::Retire).await, id);
    reply(&host, id, FileReadReply::Opened(Ok(())));
    reply(&host, id, FileReadReply::Retired);
    assert!(!carrier.is_cancelled());
    let next = start(&host, OpContext::default());
    let new_id = open(&mut peer).await;
    assert_ne!(new_id, id);
    reply(&host, new_id, FileReadReply::Opened(Ok(())));
    assert_eq!(
        request(&mut peer, 1, FileReadRequest::Pull { offset: 0 }).await,
        new_id
    );
    reply(
        &host,
        new_id,
        FileReadReply::Pulled {
            offset: 0,
            result: Ok(FileReadPart::Eof),
        },
    );
    assert_eq!(request(&mut peer, 1, FileReadRequest::Retire).await, new_id);
    reply(&host, new_id, FileReadReply::Retired);
    next.await.unwrap().unwrap();
    assert!(!carrier.is_cancelled());
}

#[tokio::test]
async fn cancellation_cannot_stop_the_replacement_carrier() {
    let host = RemoteHost::new(descriptor()).unwrap();
    let (mut old_peer, old_carrier) = attach(&host, 1);
    let ctx = OpContext::default();
    let read = start(&host, ctx.clone());
    let id = open(&mut old_peer).await;
    reply(&host, id, FileReadReply::Opened(Ok(())));
    assert_eq!(
        request(&mut old_peer, 1, FileReadRequest::Pull { offset: 0 }).await,
        id
    );
    ctx.cancel.cancel();
    assert_eq!(request(&mut old_peer, 1, FileReadRequest::Retire).await, id);
    let (_new_peer, new_carrier) = attach(&host, 2);
    assert_eq!(
        read.await.unwrap().unwrap_err().category,
        ErrorCategory::Cancelled
    );
    assert!(old_carrier.is_cancelled());
    assert!(!new_carrier.is_cancelled());
    assert!(host.supports_file_read());
}

#[tokio::test]
async fn read_slots_wait_for_retired_and_keep_the_waiters_route() {
    let host = RemoteHost::new(descriptor()).unwrap();
    let (mut peer, old_carrier) = attach(&host, 1);
    let remaining = host
        .file_read_slots
        .clone()
        .acquire_many_owned((microcrab_host_protocol::MAX_PENDING_REQUESTS - 1) as u32)
        .await
        .unwrap();
    let abandoned = start(&host, OpContext::default());
    let id = open(&mut peer).await;
    abandoned.abort();
    assert!(abandoned.await.unwrap_err().is_cancelled());
    assert_eq!(request(&mut peer, 1, FileReadRequest::Retire).await, id);
    let ctx = OpContext::default();
    let mut output = io::sink();
    let queued = host.read_file_into(&ctx, Path::new("ordinary"), &mut output);
    tokio::pin!(queued);
    tokio::select! {
        biased;
        result = &mut queued => panic!("queued read completed before capacity was released: {result:?}"),
        _ = std::future::ready(()) => (),
    }
    assert_eq!(host.file_read_slots.available_permits(), 0);
    while let Ok(frame) = peer.try_recv() {
        assert!(matches!(frame, HostFrame::Ping { .. }));
    }
    reply(&host, id, FileReadReply::Retired);
    let next = async {
        let id = open(&mut peer).await;
        reply(&host, id, FileReadReply::Opened(Ok(())));
        assert_eq!(
            request(&mut peer, 1, FileReadRequest::Pull { offset: 0 }).await,
            id
        );
        reply(
            &host,
            id,
            FileReadReply::Pulled {
                offset: 0,
                result: Ok(FileReadPart::Eof),
            },
        );
        assert_eq!(request(&mut peer, 1, FileReadRequest::Retire).await, id);
        reply(&host, id, FileReadReply::Retired);
    };
    tokio::join!(queued, next).0.unwrap();
    let last_slot = host.file_read_slots.clone().try_acquire_owned().unwrap();
    let mut output = io::sink();
    let queued = host.read_file_into(&ctx, Path::new("ordinary"), &mut output);
    tokio::pin!(queued);
    tokio::select! {
        biased;
        result = &mut queued => panic!("read should wait on the saturated route: {result:?}"),
        _ = std::future::ready(()) => (),
    }
    let (mut replacement, new_carrier) = attach(&host, 2);
    drop((remaining, last_slot));
    assert_eq!(queued.await.unwrap_err().category, ErrorCategory::Io);
    assert!(!old_carrier.is_cancelled());
    assert!(!new_carrier.is_cancelled());
    while let Ok(frame) = replacement.try_recv() {
        assert!(matches!(frame, HostFrame::Ping { .. }));
    }
}

#[tokio::test]
async fn negotiation_belongs_to_one_published_route() {
    let host = RemoteHost::new(descriptor()).unwrap();
    let (mut peer, carrier) = attach(&host, 1);
    carrier.cancel();
    assert!(host.supports_file_read());
    let read = start(&host, OpContext::default());
    assert_eq!(read.await.unwrap().unwrap_err().category, ErrorCategory::Io);
    while let Ok(frame) = peer.try_recv() {
        assert!(matches!(frame, HostFrame::Ping { .. }));
    }
    let (sender, _peer) = mpsc::channel(16);
    host.attach(sender, 2).unwrap();
    assert!(!host.supports_file_read());
    let read = start(&host, OpContext::default());
    assert_eq!(
        read.await.unwrap().unwrap_err().category,
        ErrorCategory::Unsupported
    );
}

#[tokio::test]
async fn rejects_wrong_eof_offset_and_requires_an_exact_retirement_reply() {
    let host = RemoteHost::new(descriptor()).unwrap();
    let (mut peer, carrier) = attach(&host, 1);
    let read = start(&host, OpContext::default());
    let id = open(&mut peer).await;
    reply(&host, id, FileReadReply::Opened(Ok(())));
    assert_eq!(
        request(&mut peer, 1, FileReadRequest::Pull { offset: 0 }).await,
        id
    );
    assert!(
        host.receive(
            1,
            HostFrame::FileReadReply {
                read_id: id,
                lease_generation: "wrong".into(),
                reply: FileReadReply::Retired
            }
        )
        .is_err()
    );
    reply(
        &host,
        id,
        FileReadReply::Pulled {
            offset: 1,
            result: Ok(FileReadPart::Eof),
        },
    );
    assert_eq!(request(&mut peer, 1, FileReadRequest::Retire).await, id);
    reply(
        &host,
        id,
        FileReadReply::Pulled {
            offset: 0,
            result: Ok(FileReadPart::Eof),
        },
    );
    let error = read.await.unwrap().unwrap_err();
    assert!(error.message.contains("unexpected action or offset"));
    assert!(carrier.is_cancelled());
}

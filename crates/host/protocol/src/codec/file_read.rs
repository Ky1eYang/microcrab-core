use super::{invalid, pb, proto_error, rust_error};
use crate::{FileReadPart, FileReadReply, FileReadRequest, HostFrame, MAX_CHUNK_BYTES, WireError};

fn validate_identity(read_id: &[u8; 16], lease_generation: &str) -> Result<(), WireError> {
    if *read_id == [0; 16] || lease_generation.is_empty() {
        return Err(invalid(
            "file read requires a non-nil UUID and a lease generation",
        ));
    }
    Ok(())
}

fn decode_identity(read_id: &[u8], lease_generation: &str) -> Result<[u8; 16], WireError> {
    let read_id = read_id
        .try_into()
        .map_err(|_| invalid("file read UUID must be 16 bytes"))?;
    validate_identity(&read_id, lease_generation)?;
    Ok(read_id)
}

fn validate_data(offset: u64, data: &[u8]) -> Result<(), WireError> {
    if data.is_empty() || data.len() > MAX_CHUNK_BYTES {
        return Err(invalid("file read data is outside the raw chunk bound"));
    }
    offset
        .checked_add(data.len() as u64)
        .ok_or_else(|| invalid("file read data end offset overflows u64"))?;
    Ok(())
}

pub(super) fn encode_request(
    read_id: &[u8; 16],
    lease_generation: &str,
    request: &FileReadRequest,
) -> Result<pb::FileReadRequest, WireError> {
    use pb::file_read_request::Action;
    validate_identity(read_id, lease_generation)?;
    let action = match request {
        FileReadRequest::Open { path } => Action::OpenPath(path.clone()),
        FileReadRequest::Pull { offset } => Action::PullOffset(*offset),
        FileReadRequest::Retire => Action::Retire(pb::FileReadUnit {}),
    };
    Ok(pb::FileReadRequest {
        read_id: read_id.to_vec(),
        lease_generation: lease_generation.to_owned(),
        action: Some(action),
    })
}

pub(super) fn decode_request(frame: pb::FileReadRequest) -> Result<HostFrame, WireError> {
    use pb::file_read_request::Action;
    let read_id = decode_identity(&frame.read_id, &frame.lease_generation)?;
    let request = match frame
        .action
        .ok_or_else(|| invalid("file read request has no action"))?
    {
        Action::OpenPath(path) => FileReadRequest::Open { path },
        Action::PullOffset(offset) => FileReadRequest::Pull { offset },
        Action::Retire(_) => FileReadRequest::Retire,
    };
    Ok(HostFrame::FileReadRequest {
        read_id,
        lease_generation: frame.lease_generation,
        request,
    })
}

pub(super) fn encode_reply(
    read_id: &[u8; 16],
    lease_generation: &str,
    reply: &FileReadReply,
) -> Result<pb::FileReadReply, WireError> {
    use pb::file_read_opened::Result as Opened;
    use pb::file_read_pulled::Result as Pulled;
    use pb::file_read_reply::Action;
    validate_identity(read_id, lease_generation)?;
    let action = match reply {
        FileReadReply::Opened(result) => Action::Opened(pb::FileReadOpened {
            result: Some(match result {
                Ok(()) => Opened::Ok(pb::FileReadUnit {}),
                Err(error) => Opened::Error(proto_error(error)?),
            }),
        }),
        FileReadReply::Pulled { offset, result } => Action::Pulled(pb::FileReadPulled {
            offset: Some(*offset),
            result: Some(match result {
                Ok(FileReadPart::Data(data)) => {
                    validate_data(*offset, data)?;
                    Pulled::Data(data.clone())
                }
                Ok(FileReadPart::Eof) => Pulled::Eof(pb::FileReadUnit {}),
                Err(error) => Pulled::Error(proto_error(error)?),
            }),
        }),
        FileReadReply::Retired => Action::Retired(pb::FileReadUnit {}),
    };
    Ok(pb::FileReadReply {
        read_id: read_id.to_vec(),
        lease_generation: lease_generation.to_owned(),
        action: Some(action),
    })
}

pub(super) fn decode_reply(frame: pb::FileReadReply) -> Result<HostFrame, WireError> {
    use pb::file_read_opened::Result as Opened;
    use pb::file_read_pulled::Result as Pulled;
    use pb::file_read_reply::Action;
    let read_id = decode_identity(&frame.read_id, &frame.lease_generation)?;
    let reply = match frame
        .action
        .ok_or_else(|| invalid("file read reply has no action"))?
    {
        Action::Opened(opened) => FileReadReply::Opened(match opened.result {
            Some(Opened::Ok(_)) => Ok(()),
            Some(Opened::Error(error)) => Err(rust_error(error)?),
            None => return Err(invalid("file read open reply has no result")),
        }),
        Action::Pulled(pulled) => {
            let offset = pulled
                .offset
                .ok_or_else(|| invalid("file read pull reply has no offset"))?;
            let result = match pulled.result {
                Some(Pulled::Data(data)) => {
                    validate_data(offset, &data)?;
                    Ok(FileReadPart::Data(data))
                }
                Some(Pulled::Eof(_)) => Ok(FileReadPart::Eof),
                Some(Pulled::Error(error)) => Err(rust_error(error)?),
                None => return Err(invalid("file read pull reply has no result")),
            };
            FileReadReply::Pulled { offset, result }
        }
        Action::Retired(_) => FileReadReply::Retired,
    };
    Ok(HostFrame::FileReadReply {
        read_id,
        lease_generation: frame.lease_generation,
        reply,
    })
}

#[cfg(test)]
mod tests;

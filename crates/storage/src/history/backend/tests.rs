use super::*;
use std::future::ready;

#[tokio::test]
async fn request_ancestry_reaches_the_root_past_4096_nodes() {
    let nodes: Vec<_> = (0u32..4097)
        .map(|index| Digest32::of_bytes(&index.to_le_bytes()))
        .collect();
    let request = Digest32::of_bytes(b"root request");
    let mut remaining = nodes.len();
    let rows = walk_request_heads(*nodes.last().unwrap(), |node| {
        remaining -= 1;
        assert_eq!(node, nodes[remaining]);
        let parent = remaining.checked_sub(1).map(|index| nodes[index]);
        ready(Ok((parent, parent.is_none().then_some(request))))
    })
    .await
    .unwrap();
    assert_eq!(rows.len(), nodes.len());
    assert_eq!(rows.last().unwrap(), &(nodes[0].to_hex(), Some(request.to_hex())));
}

#[tokio::test]
async fn request_ancestry_rejects_cycles_and_incomplete_walks() {
    let head = Digest32::of_bytes(b"head");
    let parent = Digest32::of_bytes(b"parent");
    let cycle = walk_request_heads(head, |node| {
        ready(Ok((Some(if node == head { parent } else { head }), None)))
    })
    .await;
    assert!(matches!(cycle, Err(Error::Audit(_))));
    let incomplete = walk_request_heads(head, |node| {
        ready(if node == head {
            Ok((Some(parent), None))
        } else {
            Err(Error::audit("missing parent"))
        })
    })
    .await;
    assert!(matches!(incomplete, Err(Error::Audit(_))));
}

//! Stage canonical MicroCrab agent WIT dependencies and emit guest bindings.
use std::fs;
use std::io;
use std::path::PathBuf;

const GUEST_WORLD_WIT: &str = "\
package microcrab:sdk-guest@0.1.0;

world chat {
  include microcrab:agent/essential@0.13.2;
  include microcrab:agent/creation@0.13.2;
}

world guest {
  include chat;
  include microcrab:agent/tools@0.13.2;
}

world chat-round {
  include chat;
  export microcrab:agent/round@0.13.2;
}

world guest-round {
  include guest;
  export microcrab:agent/round@0.13.2;
}

world chat-collab {
  include chat;
  export microcrab:agent/collaboration@0.13.2;
}

world guest-collab {
  include guest;
  export microcrab:agent/collaboration@0.13.2;
}

world chat-round-collab {
  include chat-round;
  export microcrab:agent/collaboration@0.13.2;
}

world guest-round-collab {
  include guest-round;
  export microcrab:agent/collaboration@0.13.2;
}
";

fn main() -> io::Result<()> {
    let out_dir = PathBuf::from(
        std::env::var_os("OUT_DIR")
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "OUT_DIR"))?,
    );
    let staged = microcrab_agent_wit::stage_world(GUEST_WORLD_WIT, &out_dir)?;
    let world = match (
        cfg!(feature = "tools"),
        cfg!(feature = "round-hooks"),
        cfg!(feature = "collaboration-hooks"),
    ) {
        (false, false, false) => "chat",
        (true, false, false) => "guest",
        (false, true, false) => "chat-round",
        (true, true, false) => "guest-round",
        (false, false, true) => "chat-collab",
        (true, false, true) => "guest-collab",
        (false, true, true) => "chat-round-collab",
        (true, true, true) => "guest-round-collab",
    };
    let bindings = format!(
        "wit_bindgen::generate!({{ path: {staged:?}, world: {world:?}, generate_all, pub_export_macro: true, export_macro_name: \"__export_sdk_guest\", default_bindings_module: \"microcrab_agent_sdk::bindings\" }});\n"
    );
    let dst = out_dir.join("sdk-bindings.rs");
    if fs::read(&dst).ok().as_deref() != Some(bindings.as_bytes()) {
        fs::write(&dst, bindings)?;
    }
    Ok(())
}

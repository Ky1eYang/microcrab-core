//! Typed process spawn fixture for Session admission and cleanup regressions.
use std::fmt::Write as _;

pub fn process_component_source(
    discovery_calls_host: bool,
    catalog: &str,
    repeat: usize,
    program: &str,
    args: &[&str],
) -> String {
    let escaped: String = catalog.bytes().map(|b| format!("\\{b:02x}")).collect();
    let program_data: String = program.bytes().map(|b| format!("\\{b:02x}")).collect();
    let mut args_data = String::new();
    let mut args_stores = String::new();
    let mut address = 4096;
    for (index, arg) in args.iter().enumerate() {
        let base = 3840 + index * 8;
        let len = arg.len();
        for byte in arg.bytes() {
            write!(args_data, "\\{byte:02x}").unwrap();
        }
        writeln!(args_stores, "i32.const {base} i32.const {address} i32.store").unwrap();
        writeln!(args_stores, "i32.const {} i32.const {len} i32.store", base + 4).unwrap();
        address += len;
    }
    let discovery = if discovery_calls_host {
        "call $execute drop i32.const 64 i32.load8_u if unreachable end"
    } else {
        ""
    };
    let text = format!(
        r#"(component
      {process_import}
      (alias export $host_process "spawn" (func $spawn))
      (core module $storage
        (memory (export "memory") 1)
        (global $heap (mut i32) (i32.const 8192))
        (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $size i32) (result i32)
          (local $new i32)
          global.get $heap local.get $align i32.const 1 i32.sub i32.add
          i32.const 0 local.get $align i32.sub i32.and local.tee $new
          local.get $size i32.add global.set $heap
          local.get $old_ptr if
            local.get $new local.get $old_ptr
            local.get $old_size local.get $size
            local.get $old_size local.get $size i32.lt_u select
            memory.copy
          end
          local.get $new))
      (core instance $memory (instantiate $storage))
      (core func $lower (canon lower (func $spawn)
        (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))
      (core module $code
        (import "memory" "memory" (memory 1))
        (import "host" "spawn" (func $spawn
          (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (data (i32.const 128) "{escaped}")
        (data (i32.const 2048) "[\22execute\22]")
        (data (i32.const 3000) "{program_data}")
        (data (i32.const 3100) "{{\22stdout\22:\22typed-fixture\22}}")
        (data (i32.const 3200) "permission denied")
        (data (i32.const 4096) "{args_data}")
        (func $execute (result i32)
          {args_stores}
          i32.const 3000 i32.const {program_len}
          i32.const 3840 i32.const {arg_count}
          i32.const 0 i32.const 0 i32.const 0
          i32.const 0 i32.const 0
          i32.const 0 i32.const 0 i32.const 0
          i32.const 0 i32.const 0 i32.const 64 call $spawn
          i32.const 64 i32.load8_u)
        (func (export "describe") (param i32 i32) (result i32)
          local.get 1 i32.eqz if unreachable end
          {discovery}
          i32.const 0 i32.const 0 i32.store
          i32.const 4 i32.const 128 i32.store
          i32.const 8 i32.const {length} i32.store i32.const 0)
        (func (export "invoke") (param i32 i32 i32 i32 i32 i32) (result i32)
          local.get 1 i32.eqz if unreachable end
          {repeated}
          call $execute
          if
            i32.const 16 i32.const 1 i32.store
            i32.const 20 i32.const 3200 i32.store
            i32.const 24 i32.const 17 i32.store
          else
            i32.const 16 i32.const 0 i32.store
            i32.const 20 i32.const 3100 i32.store
            i32.const 24 i32.const 26 i32.store
          end i32.const 16))
      (core instance $functions (export "spawn" (func $lower)))
      (core instance $instance (instantiate $code
        (with "memory" (instance $memory)) (with "host" (instance $functions))))
      (func (export "describe") (param "host-info" string) (result (result string (error string)))
        (canon lift (core func $instance "describe") (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc"))))
      (func (export "invoke") (param "host-info" string) (param "name" string) (param "arguments" string)
        (result (result string (error string)))
        (canon lift (core func $instance "invoke") (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc")))))"#,
        length = catalog.len(),
        program_len = program.len(),
        arg_count = args.len(),
        process_import = r#"(import "microcrab:host/types@0.2.0" (instance $types
          (type $raw_id u64)
          (export "handle-id" (type $id (eq $raw_id)))
          (type $category (enum "not-found" "permission" "timeout" "cancelled" "conflict" "unsupported" "io"))
          (export "error-category" (type $category_public (eq $category)))
          (type $error (record (field "category" $category_public) (field "retryable" bool) (field "message" string)))
          (export "host-error" (type $error_public (eq $error)))))
        (alias export $types "handle-id" (type $handle_id))
        (alias export $types "host-error" (type $host_error))
        (import "microcrab:host/process@0.2.0" (instance $host_process
          (alias outer 1 $handle_id (type $id))
          (export "handle-id" (type $id_public (eq $id)))
          (alias outer 1 $host_error (type $error))
          (export "host-error" (type $error_public (eq $error)))
          (type $handle (record (field "id" $id_public) (field "pid" (option u32))))
          (export "process-handle" (type $handle_public (eq $handle)))
          (type $pty (record (field "rows" u16) (field "cols" u16)))
          (export "pty-size" (type $pty_public (eq $pty)))
          (type $capture (enum "pipes" "private-bytes"))
          (export "capture-mode" (type $capture_public (eq $capture)))
          (type $spec (record (field "program" string) (field "args" (list string))
            (field "cwd" (option string)) (field "env" (list (tuple string string)))
            (field "pty" (option $pty_public)) (field "capture" $capture_public) (field "detach-descendants" bool)))
          (export "process-spec" (type $spec_public (eq $spec)))
          (export "spawn" (func async (param "spec" $spec_public) (result (result $handle_public (error $error_public)))))))"#,
        repeated = "call $execute drop ".repeat(repeat),
    );
    text
}

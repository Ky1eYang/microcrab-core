//! Primitive availability describes implemented backend behavior, not policy.
//! Process and shell operations delegate to the single native process owner.
use crate::NativeHost;
use microcrab_host_api::{Capabilities, HostAPI, Platform};

fn build_capabilities(
    processes: bool,
    net_enabled: bool,
    net_listen: bool,
    net_udp: bool,
) -> Capabilities {
    let mut capabilities = Capabilities::default();
    capabilities.supported_operations.extend(
        [
            "file_mutation",
            "filesystem.stat",
            "filesystem.list",
            "filesystem.open",
            "filesystem.read",
            "filesystem.write",
            "filesystem.fsync",
            "filesystem.close",
            "filesystem.mkdir",
            "filesystem.rename",
            "filesystem.remove",
            "filesystem.create-temp",
            "filesystem.atomic-write",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    if processes {
        capabilities.process_kill_tree = true;
        capabilities.supported_operations.extend(
            [
                "process.spawn",
                "process.status",
                "process.pid",
                "process.watch",
                "process.wait",
                "process.kill-tree",
                "process.stdout",
                "process.stderr",
                "process.write-stdin",
                "process.close-stdin",
                "process.release",
                "process.shell-spec",
                "process.exec",
                "shell.launch",
                "shell.launch-private",
                "shell.capture-status",
                "shell.read",
                "shell.drain",
                "shell.write",
            ]
            .into_iter()
            .map(str::to_owned),
        );
    }
    if net_enabled {
        capabilities.net_listen = net_listen;
        capabilities.net_udp = net_udp;
        capabilities.supported_operations.extend(
            [
                "net.resolve",
                "net.connect-tcp",
                "net.read",
                "net.write",
                "net.close-socket",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        if net_listen {
            capabilities.supported_operations.extend(
                ["net.listen-tcp", "net.accept", "net.close-listener"]
                    .into_iter()
                    .map(str::to_owned),
            );
        }
        if net_udp {
            capabilities.supported_operations.extend(
                ["net.bind-udp", "net.send-to", "net.recv-from", "net.close-udp"]
                    .into_iter()
                    .map(str::to_owned),
            );
        }
    }
    capabilities
}

impl HostAPI for NativeHost {
    fn platform(&self) -> Platform {
        if cfg!(target_os = "windows") {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::MacOS
        } else if cfg!(target_os = "linux") {
            Platform::Linux
        } else {
            Platform::Other
        }
    }
    fn capabilities(&self) -> &Capabilities {
        static TABLE: std::sync::LazyLock<[Capabilities; 16]> = std::sync::LazyLock::new(|| {
            std::array::from_fn(|index| {
                build_capabilities(
                    (index & 1) != 0,
                    (index & 2) != 0,
                    (index & 4) != 0,
                    (index & 8) != 0,
                )
            })
        });
        let processes = self.require_process_execution("process.spawn").is_ok();
        let net_policy = self.net.policy_snapshot().unwrap_or_default();
        let net_enabled = !net_policy.disabled;
        let index = usize::from(processes)
            | (usize::from(net_enabled) << 1)
            | (usize::from(net_enabled && net_policy.allow_listen) << 2)
            | (usize::from(net_enabled && net_policy.allow_udp) << 3);
        &TABLE[index]
    }
}

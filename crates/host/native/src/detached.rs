//! A Windows launcher for independently owned background processes.

use std::{
    ffi::OsStr,
    fs::File,
    io,
    mem::{size_of, size_of_val},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::ExitStatusExt,
    },
    path::Path,
    process::ExitStatus,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList,
        EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess,
        InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION,
        STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
    },
};

/// Observes startup of a detached native executable. Dropping the handle leaves it running.
pub struct DetachedChild(OwnedHandle);

impl DetachedChild {
    /// Spawn with null stdin/stdout, the supplied stderr file and no other inherited handles.
    /// The child uses the caller's environment and working directory. Arguments are literal
    /// Windows executable arguments. Shell scripts and command strings are not interpreted.
    pub fn spawn<'a>(
        executable: &Path,
        args: impl IntoIterator<Item = &'a OsStr>,
        stderr: &File,
    ) -> io::Result<Self> {
        let (program, mut command) = command_line(executable, args)?;
        // Duplicate only the three dedicated streams. Never toggle inheritance on the
        // caller's file, its standard handles, or any other existing process handle.
        let input = inheritable(&File::open(r"\\.\NUL")?)?;
        let output = inheritable(&File::options().write(true).open(r"\\.\NUL")?)?;
        let error = inheritable(stderr)?;
        let handles = [
            input.as_raw_handle(),
            output.as_raw_handle(),
            error.as_raw_handle(),
        ];
        let mut attributes = Attributes::new()?;
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = handles[0];
        startup.StartupInfo.hStdOutput = handles[1];
        startup.StartupInfo.hStdError = handles[2];
        startup.lpAttributeList = attributes.0.as_mut_ptr().cast();
        // SAFETY: The initialized list has one slot. Both the handle array and its
        // three owners outlive the list, including deletion on each error path.
        if unsafe {
            UpdateProcThreadAttribute(
                startup.lpAttributeList,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                size_of_val(&handles),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut process = PROCESS_INFORMATION::default();
        // SAFETY: Both UTF-16 buffers are terminated, the command buffer is writable,
        // and the extended startup structure and its handles are live through the call.
        if unsafe {
            CreateProcessW(
                program.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                1, // Required for the explicit handle list.
                DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | EXTENDED_STARTUPINFO_PRESENT,
                null(),
                null(),
                &startup.StartupInfo,
                &mut process,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Successful CreateProcessW transfers two distinct owned kernel handles.
        unsafe {
            drop(OwnedHandle::from_raw_handle(process.hThread));
            Ok(Self(OwnedHandle::from_raw_handle(process.hProcess)))
        }
    }

    /// Poll without consuming the exit status or blocking the calling thread.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let process = self.0.as_raw_handle();
        // SAFETY: The borrowed process handle stays open for both calls.
        match unsafe { WaitForSingleObject(process, 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0;
                // SAFETY: The process is signalled and the exit code has writable storage.
                if unsafe { GetExitCodeProcess(process, &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(ExitStatus::from_raw(code)))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }
}

fn inheritable(file: &File) -> io::Result<OwnedHandle> {
    let mut duplicate = null_mut();
    // SAFETY: Both process handles refer to this process. The file is borrowed for the
    // duration of the call, and only the new duplicate is marked inheritable.
    unsafe {
        let current = GetCurrentProcess();
        if DuplicateHandle(
            current,
            file.as_raw_handle(),
            current,
            &mut duplicate,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(duplicate))
    }
}

struct Attributes(Vec<usize>);

impl Attributes {
    fn new() -> io::Result<Self> {
        let mut bytes = 0;
        // SAFETY: A null list requests the required buffer size for one attribute.
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut bytes) };
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        // SAFETY: The allocation is pointer-aligned, at least bytes long and never resized.
        if unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 1, 0, &mut bytes)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(storage))
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: The list was initialized in this allocation and is deleted exactly once.
        unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) };
    }
}

fn command_line<'a>(
    executable: &Path,
    args: impl IntoIterator<Item = &'a OsStr>,
) -> io::Result<(Vec<u16>, Vec<u16>)> {
    const QUOTE: u16 = b'"' as u16;
    const SLASH: u16 = b'\\' as u16;
    let mut program: Vec<_> = executable.as_os_str().encode_wide().collect();
    if !executable.is_absolute() || program.contains(&QUOTE) || program.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an absolute executable path without quotes or NUL",
        ));
    }
    let mut line = vec![QUOTE];
    line.extend_from_slice(&program);
    line.push(QUOTE);
    program.push(0);
    for arg in args {
        line.extend([b' ' as u16, QUOTE]);
        // Windows argv parsing treats backslashes specially only before quotes,
        // including the closing quote that follows a trailing path separator.
        let mut slashes = 0;
        for ch in arg.encode_wide() {
            if ch == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "argument contains NUL",
                ));
            }
            if ch == QUOTE {
                line.extend(std::iter::repeat_n(SLASH, slashes + 1));
            }
            line.push(ch);
            slashes = if ch == SLASH { slashes + 1 } else { 0 };
        }
        line.extend(std::iter::repeat_n(SLASH, slashes));
        line.push(QUOTE);
    }
    line.push(0);
    Ok((program, line))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn rejects_ambiguous_programs_and_embedded_nul_before_launch() {
        for (path, argument) in [("relative.exe", ""), (r"C:\program.exe", "x\0y")] {
            let error = command_line(Path::new(path), [OsStr::new(argument)]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        let dir = tempfile::tempdir().unwrap();
        let log = tempfile::tempfile().unwrap();
        let missing = dir.path().join("missing.exe");
        assert!(matches!(
            DetachedChild::spawn(&missing, [], &log),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn detached_args_and_stderr_roundtrip() {
        const MARKER: &str = "detached-child-argv";
        let samples = ["", r"a b\", r#"embedded\"quote"#, "目录 🦀", "a\tb"];
        let args: Vec<_> = std::env::args().collect();
        if let Some(index) = args.iter().position(|arg| arg == MARKER) {
            assert_eq!(&args[index + 1..], samples);
            eprintln!("detached argument check completed");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stderr.log");
        let log = File::create(&path).unwrap();
        let exe = std::env::current_exe().unwrap();
        let arguments = [
            "--exact",
            "detached::tests::detached_args_and_stderr_roundtrip",
            "--nocapture",
            "--",
            MARKER,
        ];
        let mut child = DetachedChild::spawn(
            &exe,
            arguments.into_iter().chain(samples).map(OsStr::new),
            &log,
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "detached child exited with {status}");
                assert_eq!(child.try_wait().unwrap(), Some(status));
                break;
            }
            assert!(Instant::now() < deadline, "detached child did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            std::fs::read_to_string(path).unwrap().trim(),
            "detached argument check completed"
        );
    }
}

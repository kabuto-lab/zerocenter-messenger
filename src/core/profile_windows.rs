//! Exact, protected owner-only DACL without shell commands or account names.
use std::{ffi::c_void, io, os::windows::ffi::OsStrExt, path::Path, ptr};

const DACL: u32 = 0x4;
const PROTECTED_DACL: u32 = 0x8000_0000;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        buffer: *mut c_void,
        length: u32,
        needed: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *const c_void, text: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn SetFileSecurityW(path: *const u16, information: u32, descriptor: *const c_void) -> i32;
    #[cfg(test)]
    fn GetFileSecurityW(
        path: *const u16,
        information: u32,
        descriptor: *mut c_void,
        size: u32,
        needed: *mut u32,
    ) -> i32;
    #[cfg(test)]
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor: *const c_void,
        revision: u32,
        information: u32,
        text: *mut *mut u16,
        size: *mut u32,
    ) -> i32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

struct Token(*mut c_void);
impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: constructed only from a successfully opened token handle.
        unsafe {
            CloseHandle(self.0);
        }
    }
}
struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: these conversion APIs allocate their results with LocalAlloc.
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn checked(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// Copy a NUL-terminated string returned by a successful Windows conversion.
unsafe fn copy_text(text: *const u16) -> String {
    let mut length = 0;
    // SAFETY: caller supplies the live NUL-terminated API allocation.
    unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
    }
}

pub(super) fn protect(path: &Path) -> io::Result<()> {
    // Resolve the process token SID, never a spoofable USERNAME/USERDOMAIN.
    // All buffers below remain live for the corresponding API calls.
    unsafe {
        let mut token = ptr::null_mut();
        checked(OpenProcessToken(GetCurrentProcess(), 0x8, &mut token))?;
        let token = Token(token);
        let mut needed = 0;
        GetTokenInformation(token.0, 1, ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        // usize storage gives TOKEN_USER pointer alignment on either bitness.
        let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        checked(GetTokenInformation(
            token.0,
            1,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ))?;
        // TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first field is PSID.
        let sid = *(buffer.as_ptr().cast::<*const c_void>());
        let mut text = ptr::null_mut();
        checked(ConvertSidToStringSidW(sid, &mut text))?;
        let text = Local(text.cast());
        let sddl = wide(&format!("D:P(A;;FA;;;{})", copy_text(text.0.cast())));
        let mut descriptor = ptr::null_mut();
        checked(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            ptr::null_mut(),
        ))?;
        let descriptor = Local(descriptor);
        let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        checked(SetFileSecurityW(
            path.as_ptr(),
            DACL | PROTECTED_DACL,
            descriptor.0,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restored_explicit_grants_are_removed_without_rewriting_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("acl-test.txt");
        std::fs::write(&path, b"synthetic data, no profile keys").unwrap();
        let result = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/inheritance:e", "/grant", "*S-1-1-0:R"])
            .output()
            .unwrap();
        assert!(result.status.success());
        let before = std::fs::read(&path).unwrap();
        protect(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        // Inspect the actual descriptor, independent of icacls display locale.
        unsafe {
            let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let mut needed = 0;
            GetFileSecurityW(path.as_ptr(), DACL, ptr::null_mut(), 0, &mut needed);
            assert!(needed > 0);
            let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
            checked(GetFileSecurityW(
                path.as_ptr(),
                DACL,
                buffer.as_mut_ptr().cast(),
                needed,
                &mut needed,
            ))
            .unwrap();
            let mut text = ptr::null_mut();
            checked(ConvertSecurityDescriptorToStringSecurityDescriptorW(
                buffer.as_ptr().cast(),
                1,
                DACL,
                &mut text,
                ptr::null_mut(),
            ))
            .unwrap();
            let text = Local(text.cast());
            let sddl = copy_text(text.0.cast());
            assert!(sddl.starts_with("D:P(A;;FA;;;"), "{sddl}");
            assert_eq!(sddl.matches('(').count(), 1, "{sddl}");
            assert!(!sddl.contains(";;;WD)"), "{sddl}");
        }
    }
}

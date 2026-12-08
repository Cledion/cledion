//! Owner-only protection: modes on Unix, a protected DACL for the current user on Windows.

use std::path::Path;

/// Makes `path` reachable by its owner only: a folder (mode 0700 on Unix), or on Windows a file
/// too. On Windows what is made inside a folder inherits that.
pub fn protect(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(windows)]
    {
        win::protect(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// Whether only the current user can reach `path` (never a link), read back from the system.
pub fn owner_only(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o077 == 0
    }
    #[cfg(windows)]
    {
        win::owner_only(path, meta.is_dir())
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        AddAccessAllowedAceEx, EqualSid, GetAce, GetLengthSid, GetSecurityDescriptorControl,
        GetTokenInformation, InitializeAcl, TokenUser, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        ACL_REVISION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const FILE_ALL_ACCESS: u32 = 0x001F_01FF;

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    /// The current user's `TOKEN_USER`, in a buffer aligned for it.
    struct User {
        buffer: Vec<u64>,
    }

    impl User {
        fn current() -> io::Result<User> {
            let mut token: HANDLE = null_mut();
            // SAFETY: the pseudo-handle of this process and a valid out-pointer.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut len = 0u32;
            // SAFETY: a size query: no buffer, a valid out-pointer for the size.
            unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len) };
            let mut buffer = vec![0u64; (len as usize).div_ceil(8).max(1)];
            // SAFETY: the buffer holds at least `len` bytes.
            let ok = unsafe {
                GetTokenInformation(token, TokenUser, buffer.as_mut_ptr().cast(), len, &mut len)
            };
            // SAFETY: the handle was opened above and is closed once.
            unsafe { CloseHandle(token) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(User { buffer })
        }

        fn sid(&self) -> PSID {
            // SAFETY: the buffer was filled with a TOKEN_USER and outlives the SID it points into.
            unsafe { (*self.buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid }
        }
    }

    pub fn protect(path: &Path) -> io::Result<()> {
        let user = User::current()?;
        let sid = user.sid();
        // SAFETY: a valid SID from the token.
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        let size = std::mem::size_of::<ACL>() + std::mem::size_of::<ACCESS_ALLOWED_ACE>()
            - std::mem::size_of::<u32>()
            + sid_len;
        let size = (size + 3) & !3;
        let mut acl = vec![0u64; size.div_ceil(8)];
        let acl_ptr = acl.as_mut_ptr().cast::<ACL>();
        // SAFETY: the buffer holds `size` bytes, aligned for an ACL.
        if unsafe { InitializeAcl(acl_ptr, size as u32, ACL_REVISION) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: an initialised ACL with room for one ACE of this SID.
        let added = unsafe {
            AddAccessAllowedAceEx(
                acl_ptr,
                ACL_REVISION,
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                FILE_ALL_ACCESS,
                sid,
            )
        };
        if added == 0 {
            return Err(io::Error::last_os_error());
        }
        let name = wide(path);
        // SAFETY: a NUL-terminated path and the ACL built above; owner, group and SACL unchanged.
        let status = unsafe {
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl_ptr,
                null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }

    pub fn owner_only(path: &Path, protected: bool) -> bool {
        let Ok(user) = User::current() else {
            return false;
        };
        let name = wide(path);
        let mut dacl: *mut ACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: a NUL-terminated path and valid out-pointers; the descriptor is freed below.
        let status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return false;
        }
        // SAFETY: `dacl` points into `descriptor`, which is alive until freed here.
        let ok = unsafe { only_user(descriptor, dacl, user.sid(), protected) };
        // SAFETY: the descriptor was allocated by GetNamedSecurityInfoW.
        unsafe { LocalFree(descriptor) };
        ok
    }

    /// Whether every DACL entry allows the user alone; a missing DACL lets everyone in.
    ///
    /// # Safety
    /// `descriptor` and `dacl` come from one `GetNamedSecurityInfoW` call and are alive.
    unsafe fn only_user(
        descriptor: PSECURITY_DESCRIPTOR,
        dacl: *mut ACL,
        sid: PSID,
        protected: bool,
    ) -> bool {
        if dacl.is_null() {
            return false;
        }
        if protected {
            let mut control = 0u16;
            let mut revision = 0u32;
            if GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) == 0
                || control & SE_DACL_PROTECTED == 0
            {
                return false;
            }
        }
        let count = (*dacl).AceCount;
        if count == 0 {
            return false;
        }
        for i in 0..u32::from(count) {
            let mut ace: *mut c_void = null_mut();
            if GetAce(dacl, i, &mut ace) == 0 {
                return false;
            }
            if (*ace.cast::<ACE_HEADER>()).AceType != ACCESS_ALLOWED_ACE_TYPE {
                return false;
            }
            let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
            let ace_sid: PSID = std::ptr::addr_of_mut!((*allowed).SidStart).cast();
            if EqualSid(ace_sid, sid) == 0 {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_protected_folder_and_what_is_made_in_it_read_back_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir(&dir).unwrap();
        protect(&dir).unwrap();
        assert!(owner_only(&dir));
        let file = dir.join("key");
        std::fs::write(&file, "k").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(owner_only(&file));
    }

    #[test]
    fn a_folder_open_to_others_is_not_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("open");
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(!owner_only(&dir), "it takes what its parent passes down");
        assert!(!owner_only(&tmp.path().join("missing")));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_never_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        protect(&target).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(!owner_only(&link));
    }

    #[cfg(windows)]
    #[test]
    fn a_protected_file_reads_back_owner_only_with_no_inherited_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("settlement.tmp");
        std::fs::File::create(&file).unwrap();
        let result = protect(&file);
        assert!(result.is_ok(), "{result:?}");
        assert!(win::owner_only(&file, true));
    }
}

use anyhow::{Result, ensure};
use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, Prefix};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
    GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetTokenInformation,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenSessionId, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL,
    WRITE_DAC,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub(super) fn wide(text: impl AsRef<OsStr>) -> Result<Vec<u16>> {
    let mut text: Vec<u16> = text.as_ref().encode_wide().collect();
    ensure!(!text.contains(&0), "NUL in Windows object name");
    text.push(0);
    Ok(text)
}

pub(super) fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

pub(super) struct Local(pub *mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

pub(super) fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        // The caller transfers a newly created Win32 handle to this guard.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

pub(super) fn sid_text(sid: *mut c_void) -> Result<String> {
    ensure!(!sid.is_null(), "Missing Windows user SID");
    let mut text = null_mut();
    check(unsafe { ConvertSidToStringSidW(sid, &mut text) })?;
    let _allocation = Local(text.cast());
    let mut len = 0;
    unsafe {
        while *text.add(len) != 0 {
            len += 1;
        }
        Ok(String::from_utf16(std::slice::from_raw_parts(text, len))?)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct User {
    pub sid: String,
    pub session: u32,
}

impl User {
    pub fn current() -> Result<Self> {
        let mut token = null_mut();
        check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
        Self::from_token(owned(token)?.as_raw_handle())
    }

    pub fn from_token(token: HANDLE) -> Result<Self> {
        let mut size = 0;
        unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut size) };
        ensure!(
            size >= size_of::<TOKEN_USER>() as u32 && size <= 65536,
            "Invalid user token"
        );
        // GetTokenInformation includes pointer-aligned TOKEN_USER and its SID.
        let mut data = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
        check(unsafe {
            GetTokenInformation(token, TokenUser, data.as_mut_ptr().cast(), size, &mut size)
        })?;
        let sid = sid_text(unsafe { (*(data.as_ptr().cast::<TOKEN_USER>())).User.Sid })?;
        let mut session = 0u32;
        check(unsafe {
            GetTokenInformation(
                token,
                TokenSessionId,
                (&mut session as *mut u32).cast(),
                size_of::<u32>() as u32,
                &mut size,
            )
        })?;
        Ok(Self { sid, session })
    }
}

pub(super) struct Security(Local);

impl Security {
    pub fn new(user: &User, inherit: bool) -> Result<Self> {
        let flags = if inherit { "OICI" } else { "" };
        let sddl = wide(format!(
            "O:{sid}D:P(A;{flags};GA;;;{sid})(A;{flags};GA;;;SY)",
            sid = user.sid
        ))?;
        let mut descriptor = null_mut();
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                null_mut(),
            )
        })?;
        Ok(Self(Local(descriptor)))
    }

    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: 0,
        }
    }

    fn dacl(&self) -> Result<*mut ACL> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut acl = null_mut();
        check(unsafe {
            GetSecurityDescriptorDacl(self.0.0, &mut present, &mut acl, &mut defaulted)
        })?;
        ensure!(present != 0 && !acl.is_null(), "Missing private DACL");
        Ok(acl)
    }
}

fn check_absolute(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "Expected an absolute directory");
    ensure!(
        matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))),
        "Private storage must be on a local Windows volume"
    );
    ensure!(
        !path.components().any(|p| matches!(p, Component::ParentDir)),
        "Parent traversal in private storage path"
    );
    Ok(())
}

fn directory_handle(path: &Path, access: u32) -> Result<File> {
    let path = wide(path)?;
    let handle = owned(unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    })?;
    let file = File::from(handle);
    use std::os::windows::fs::MetadataExt;
    let meta = file.metadata()?;
    ensure!(
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0,
        "Reparse points are not allowed in private storage"
    );
    Ok(file)
}

// Keep ancestors open without FILE_SHARE_DELETE to prevent path redirection while
// creating/opening a private object. Never change security on existing ancestors.
fn ancestors(path: &Path, create: bool, security: &Security) -> Result<Vec<File>> {
    check_absolute(path)?;
    let mut handles = Vec::new();
    for ancestor in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        if create && !ancestor.try_exists()? {
            let name = wide(ancestor)?;
            let attributes = security.attributes();
            let result = unsafe { CreateDirectoryW(name.as_ptr(), &attributes) };
            if result == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(183) {
                    // ERROR_ALREADY_EXISTS
                    return Err(error.into());
                }
            }
        }
        handles.push(directory_handle(ancestor, FILE_READ_ATTRIBUTES)?);
    }
    Ok(handles)
}

pub(super) fn file_security(
    file: &impl AsRawHandle,
    user: &User,
    require_private: bool,
) -> Result<()> {
    let mut owner = null_mut();
    let mut acl = null_mut();
    let mut descriptor = null_mut();
    status(unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        )
    })?;
    let _descriptor = Local(descriptor);
    ensure!(
        sid_text(owner)? == user.sid,
        "Private storage is not owned by this user"
    );
    if !require_private {
        return Ok(());
    }
    let mut control = 0;
    let mut revision = 0;
    check(unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) })?;
    ensure!(
        control & SE_DACL_PROTECTED != 0 && !acl.is_null(),
        "Storage DACL is not protected"
    );
    let mut user_access = false;
    for i in 0..unsafe { (*acl).AceCount } {
        let mut ace = null_mut();
        check(unsafe { GetAce(acl, i as u32, &mut ace) })?;
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        ensure!(
            header.AceType == 0 && header.AceSize as usize >= size_of::<ACCESS_ALLOWED_ACE>(),
            "Unexpected private storage ACE"
        ); // ACCESS_ALLOWED_ACE_TYPE
        let ace = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = sid_text(std::ptr::addr_of!(ace.SidStart).cast_mut().cast())?;
        ensure!(
            sid == user.sid || sid == "S-1-5-18",
            "Storage grants access to another user"
        );
        if sid == user.sid
            && (ace.Mask & FILE_GENERIC_READ == FILE_GENERIC_READ || ace.Mask & 0x90000000 != 0)
        {
            // GENERIC_ALL or GENERIC_READ may be retained in the DACL.
            user_access = true;
        }
    }
    ensure!(user_access, "Storage does not grant access to this user");
    Ok(())
}

pub fn private_directory(path: &Path) -> Result<()> {
    let user = User::current()?;
    let security = Security::new(&user, true)?;
    let _ancestors = ancestors(path, true, &security)?;
    let file = directory_handle(path, FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)?;
    file_security(&file, &user, false)?;
    status(unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            security.dacl()?,
            null_mut(),
        )
    })?;
    file_security(&file, &user, true)
}

pub fn open_private_file(path: &Path, limit: u64) -> Result<File> {
    let user = User::current()?;
    let security = Security::new(&user, false)?;
    let _ancestors = ancestors(
        path.parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?,
        false,
        &security,
    )?;
    let name = wide(path)?;
    let handle = owned(unsafe {
        CreateFileW(
            name.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    })?;
    let file = File::from(handle);
    use std::os::windows::fs::MetadataExt;
    let meta = file.metadata()?;
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    check(unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) })?;
    ensure!(
        meta.is_file()
            && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && meta.len() <= limit
            && information.nNumberOfLinks == 1,
        "Private file is invalid, linked, or too large"
    );
    file_security(&file, &user, true)?;
    Ok(file)
}

pub fn create_private_file(path: &Path) -> Result<File> {
    let user = User::current()?;
    let security = Security::new(&user, false)?;
    let _ancestors = ancestors(
        path.parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?,
        false,
        &security,
    )?;
    let name = wide(path)?;
    let attributes = security.attributes();
    let file = File::from(owned(unsafe {
        CreateFileW(
            name.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    })?);
    file_security(&file, &user, true)?;
    Ok(file)
}

pub fn reject_reparse_points(path: &Path) -> Result<()> {
    check_absolute(path)?;
    use std::os::windows::fs::MetadataExt;
    for ancestor in path.ancestors() {
        let meta = ancestor.symlink_metadata()?;
        ensure!(
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "Reparse point in path"
        );
    }
    Ok(())
}

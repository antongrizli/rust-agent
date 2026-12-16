// Linux dynamic launch only. A binary run without the agent behaves as usual.
fn rust_agent_parent(protocol: u8) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        type Parent = unsafe extern "C" fn(u8, *mut u8, usize) -> i32;
        #[link(name = "dl")]
        unsafe extern "C" {
            fn dlsym(
                handle: *mut std::ffi::c_void,
                name: *const std::ffi::c_char,
            ) -> *mut std::ffi::c_void;
        }
        static PARENT: std::sync::OnceLock<Option<Parent>> = std::sync::OnceLock::new();
        let parent = (*PARENT.get_or_init(|| {
            // SAFETY: RTLD_DEFAULT searches the preload objects. This versioned
            // symbol is exported by libtls_preload with the signature above.
            unsafe {
                let ptr = dlsym(
                    std::ptr::null_mut(),
                    b"rust_agent_broker_parent_v1\0".as_ptr().cast(),
                );
                if ptr.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<*mut std::ffi::c_void, Parent>(ptr))
                }
            }
        }))?;
        let mut bytes = [0; 56];
        // SAFETY: the buffer lives for the call and includes the terminating NUL.
        if unsafe { parent(protocol, bytes.as_mut_ptr(), bytes.len()) } == 1 {
            return String::from_utf8(bytes[..55].to_vec()).ok();
        }
    }
    None
}

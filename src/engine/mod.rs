pub mod cpu;
pub mod machine;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod native_unix;
#[cfg(all(windows, target_arch = "x86_64"))]
pub mod native_win;
pub mod statics;

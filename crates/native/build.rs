use std::env;

fn main() {
    let target = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target == "windows" {
        println!("cargo:rerun-if-changed=c");
        println!("cargo:rerun-if-changed=../../drivers/windows/inputshare_filter.h");
        assert_eq!(
            env::var("CARGO_CFG_TARGET_ENV").as_deref(),
            Ok("msvc"),
            "The Windows native backend requires MSVC and the Windows SDK"
        );
        let mut build = cc::Build::new();
        build
            .std("c17")
            .include("c/include")
            .include("c/windows")
            .include("../../drivers/windows")
            .define("UNICODE", None)
            .define("_UNICODE", None)
            .define("_WIN32_WINNT", "0x0A00")
            .flag_if_supported("/W4")
            .flag_if_supported("/guard:cf");
        for file in ["discovery", "session", "output", "supervisor", "capture"] {
            build.file(format!("c/windows/{file}.c"));
        }
        build.compile("inputshare_windows");
        for lib in [
            "user32", "setupapi", "cfgmgr32", "hid", "wtsapi32", "advapi32", "shell32", "powrprof",
            "uuid",
        ] {
            println!("cargo:rustc-link-lib={lib}");
        }
        return;
    }
    if target != "linux" {
        return;
    }
    println!("cargo:rerun-if-changed=c");
    let mut build = cc::Build::new();
    build
        .std("c17")
        .define("_GNU_SOURCE", None)
        .include("c/include")
        .flag_if_supported("-Werror=implicit-function-declaration")
        .flag_if_supported("-fstack-protector-strong");
    for lib in ["libudev", "libevdev", "libinput", "libsystemd"] {
        let mut config = pkg_config::Config::new();
        if lib == "libinput" {
            config.atleast_version("1.19");
        }
        build.includes(config.probe(lib).unwrap().include_paths);
    }
    for file in ["discovery", "session", "evdev", "touchpad", "uinput"] {
        build.file(format!("c/linux/{file}.c"));
    }
    build.compile("inputshare");
    println!("cargo:rustc-link-lib=rt");
}

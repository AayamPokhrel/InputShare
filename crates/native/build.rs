use std::env;

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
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

fn main() {
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=../../assets/inputshare.ico");
        winresource::WindowsResource::new()
            .set_icon("../../assets/inputshare.ico")
            .set("FileDescription", "InputShare")
            .set("ProductName", "InputShare")
            .compile()
            .expect("compile Windows application resources");
    }

    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into())
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    slint_build::compile_with_config("ui/app.slint", config).unwrap();
}

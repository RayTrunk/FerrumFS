fn main() {
    println!("cargo:rerun-if-changed=assets/ferrumfs.ico");

    #[cfg(target_os = "windows")]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/ferrumfs.ico");
        res.set("ProductName", "FerrumFS");
        res.set("FileDescription", "FerrumFS Dual-Pane File Manager");
        res.set("LegalCopyright", "(c) 2026 R.Trunk (MIT License)");
        res.compile()
            .expect("failed to embed Windows icon resource");
    }
}

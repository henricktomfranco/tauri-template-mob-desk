fn main() {
    if let Ok(out_dir) = std::env::var("OUT_DIR") {
        println!("cargo:rustc-env=TAURI_OUT_DIR={out_dir}");
    }
    println!("cargo:rerun-if-changed=build.rs");
}

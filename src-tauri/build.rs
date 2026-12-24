fn main() {
    // Keep TAURI_OUT_DIR available for codegen consumers.
    if let Ok(out_dir) = std::env::var("OUT_DIR") {
        println!("cargo:rustc-env=TAURI_OUT_DIR={out_dir}");
    }
    tauri_build::build()
}

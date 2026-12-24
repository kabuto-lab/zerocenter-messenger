//! Windows MSVC: libFuzzer brings its own `main` from a static library, and the
//! linker takes it only when asked. `cargo fuzz` asks for it in every artifact,
//! which breaks the cdylib of our dependencies (`if-watch`, ME55 itself). Hence
//! build with `cargo fuzz build --no-include-main-msvc` and ask here, for the
//! binaries of this crate only.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/include:main");
    }
}

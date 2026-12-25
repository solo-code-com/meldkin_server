fn main() {
    let paths = meldkin_desktop::paths::AppPaths::resolve().expect("resolve app paths");
    println!("meldkin-desktop data_dir={}", paths.data_dir().display());
}

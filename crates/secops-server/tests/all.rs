//! Every integration test of the server in one binary: the server is linked once, not once per file.

mod analyst;
mod contain;
mod crown;
mod deception;
mod hunt;
mod integrity;
mod intel;
mod noise;
mod notifications;
mod notify;
mod server;
mod setup;
mod sigma;
mod updates;
mod validation;
mod xdr;

#[test]
fn every_test_file_is_in_this_binary() {
    let here = include_str!("all.rs");
    for file in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests")).unwrap() {
        let name = file.unwrap().file_name().into_string().unwrap();
        if let Some(module) = name
            .strip_suffix(".rs")
            .filter(|m| !["all", "geo"].contains(m))
        {
            let line = format!("mod {module};");
            assert!(here.lines().any(|l| l == line), "{name} is not in all.rs");
        }
    }
}

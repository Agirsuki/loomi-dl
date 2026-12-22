use std::path::PathBuf;

use sha2::{Digest, Sha256};

const OFFICIAL_PLUGINS: &[&str] = &[
    "baidu",
    "quark",
    "pan123",
    "mega",
    "pikpak",
    "pixeldrain",
    "gofile",
    "mediafire",
    "buzzheavier",
    "uc",
    "lanzou",
    "alipan",
    "xunlei",
];

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let plugins_root = manifest_dir.join("../../plugins");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    let mut generated =
        String::from("pub const BUILTIN_PLUGINS: &[loomi_dl_plugin::BuiltinPluginBundle] = &[\n");

    for id in OFFICIAL_PLUGINS {
        let dir = plugins_root.join(id);
        let manifest_path = dir.join("manifest.json");
        let js_path = dir.join("plugin.js");

        println!("cargo:rerun-if-changed={}", manifest_path.display());
        println!("cargo:rerun-if-changed={}", js_path.display());

        let manifest_str = std::fs::read_to_string(&manifest_path).unwrap_or_else(|e| {
            panic!(
                "missing official plugin manifest {}: {e}",
                manifest_path.display()
            )
        });
        let js_bytes = std::fs::read(&js_path).unwrap_or_else(|e| {
            panic!("missing official plugin script {}: {e}", js_path.display())
        });

        let parsed: serde_json::Value = serde_json::from_str(&manifest_str)
            .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", manifest_path.display()));
        let expected_sha = parsed
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("missing sha256 in {}", manifest_path.display()));
        let actual_sha = hex::encode(Sha256::digest(&js_bytes));
        assert!(
            expected_sha.len() == 64
                && expected_sha
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "official plugin '{id}' manifest sha256 must be strictly 64 lowercase hex chars: {expected_sha}"
        );
        assert_eq!(
            actual_sha, expected_sha,
            "official plugin '{id}' sha256 mismatch: manifest={expected_sha}, actual={actual_sha}"
        );

        let m_abs = manifest_path
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let j_abs = js_path
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        // Strip Windows verbatim prefix `\\?\` / `//?/` if emitted by canonicalize.
        let m_clean = m_abs.strip_prefix("//?/").unwrap_or(&m_abs);
        let j_clean = j_abs.strip_prefix("//?/").unwrap_or(&j_abs);

        generated.push_str(&format!(
            "    loomi_dl_plugin::BuiltinPluginBundle {{\n\
             \x20       id: {id:?},\n\
             \x20       manifest_json: include_str!({m_clean:?}),\n\
             \x20       plugin_js: include_str!({j_clean:?}),\n\
             \x20   }},\n"
        ));
    }

    generated.push_str("];\n");
    std::fs::write(out_dir.join("builtin_plugins.rs"), generated).unwrap();
}

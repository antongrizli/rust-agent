//! Build-time only. The runtime reader never needs binutils.
use super::*;
use std::{fs, io, process::Command};

fn selected(app: &[u8], file: Option<&[u8]>) -> io::Result<(ElfInfo, BTreeSet<String>)> {
    let mut names = BTreeSet::new();
    let mut info = ElfInfo::default();
    resolve(&mut info, app, file, false, Some(&mut names)).map_err(io::Error::other)?;
    if !info
        .hook_vaddrs
        .get("otel_tls")
        .is_some_and(|v| *v > 0 && v % 8 == 0)
        || !info.hook_vaddrs.contains_key("bt_poll0")
    {
        return Err(io::Error::other(
            "expected a supported ARM64 or x86_64 OTel/Tokio executable with symbols",
        ));
    }
    info.hook_vaddrs
        .retain(|k, _| k == "otel_tls" || k.starts_with("bt_poll") || k.starts_with("condvar_"));
    Ok((info, names))
}

fn copy(args: &[&str], dir: &Path) -> io::Result<()> {
    let status = Command::new("objcopy")
        .current_dir(dir)
        .args(args)
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("objcopy failed: {status}")));
    }
    Ok(())
}

pub fn generate(app: &[u8], root: &Path) -> io::Result<PathBuf> {
    let output = companion_path(root, app)
        .ok_or_else(|| io::Error::other("missing or invalid GNU build ID"))?;
    let (expected, names) = selected(app, None)?;
    let parent = output.parent().unwrap();
    fs::create_dir_all(parent)?;
    let dir = parent.join(format!(".generate-{}", std::process::id()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(&dir)?;
    let result = (|| {
        fs::write(dir.join("app"), app)?;
        fs::write(
            dir.join("symbols"),
            names.into_iter().collect::<Vec<_>>().join("\n") + "\n",
        )?;
        copy(&["--only-keep-debug", "app", "debug"], &dir)?;
        copy(
            &["--strip-all", "--keep-symbols=symbols", "debug", "compact"],
            &dir,
        )?;
        let compact = dir.join("compact");
        let data = fs::read(&compact)?;
        let (actual, _) = selected(app, Some(&data))?;
        if expected.hook_vaddrs != actual.hook_vaddrs {
            return Err(io::Error::other(
                "companion hook addresses differ from input",
            ));
        }
        fs::rename(compact, &output)?;
        Ok(output)
    })();
    let _ = fs::remove_dir_all(dir);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_truncated_and_unsupported_input_before_writing() {
        let app = fs::read(std::env::current_exe().unwrap()).unwrap();
        let root = Path::new("unused-debug-root");
        for len in [0, 4, 63, app.len()] {
            assert!(generate(&app[..len], root).is_err());
        }
        let hex = super::super::super::encode_hex(build_id(&app).unwrap());
        assert_eq!(
            companion_path(root, &app).unwrap(),
            root.join(format!(".build-id/{}/{}.debug", &hex[..2], &hex[2..]))
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    #[test]
    fn stripped_round_trip_preserves_only_required_symbols() {
        let root = std::env::temp_dir().join(format!("companion-test-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("fixture.c"), r#"
            const char marker[] = "opentelemetry-0.33.1/src/context.rs";
            __thread char padding[16] = {1};
            __thread char _RNvNCNKNvNtCsfjgnOmCGCOD_13opentelemetry7context15CURRENT_CONTEXT0023___RUST_STD_INTERNAL_VAL[64];
            void _ZN5tokio7runtime4task3raw4poll3fooE(void) {}
            void unrelated(void) {}
            int main(void) { return 0; }
        "#).unwrap();
        assert!(
            Command::new("gcc")
                .current_dir(&root)
                .args(["-g", "-Wl,--build-id", "fixture.c", "-o", "full"])
                .status()
                .unwrap()
                .success()
        );
        let app = fs::read(root.join("full")).unwrap();
        let path = generate(&app, &root).unwrap();
        copy(&["--strip-all", "full", "stripped"], &root).unwrap();
        let stripped = fs::read(root.join("stripped")).unwrap();
        assert_eq!(companion_path(&root, &stripped).unwrap(), path);
        let compact = fs::read(&path).unwrap();
        let (info, _) = selected(&stripped, Some(&compact)).unwrap();
        assert_eq!(info.hook_sources["bt_poll0"], "build-id");
        assert!(!compact.windows(9).any(|s| s == b"unrelated"));
        assert!(
            !sections(&compact)
                .iter()
                .any(|s| s.name.starts_with(".debug"))
        );
        assert!(generate(&stripped, &root).is_err());
        assert_eq!(fs::read(path).unwrap(), compact);
        fs::remove_dir_all(root).unwrap();
    }
}

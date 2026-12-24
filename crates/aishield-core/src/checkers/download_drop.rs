use crate::checker::{Checker, InspectContext};
use crate::model::{CheckerCategory, Finding, ScanTarget, Severity, DEFAULT_MAX_DIR_DEPTH};
use anyhow::Result;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use walkdir::WalkDir;

const MASQUERADE_OUTER_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "md", "rtf", "odt", "jpg",
    "jpeg", "png", "gif", "bmp", "webp", "svg", "ico", "mp3", "mp4", "mov", "avi", "mkv", "wav",
    "zip", "rar", "7z",
];

const DANGEROUS_FINAL_EXTS: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "jse", "wsf", "wsh", "msi",
    "msp", "hta", "cpl", "jar", "lnk", "app", "command", "sh", "bash", "zsh", "mjs", "cjs", "js",
    "py", "rb", "dmg", "pkg", "deb", "rpm", "run", "bin", "elf",
];

const BENIGN_DOC_IMAGE_EXTS: &[&str] = &[
    "pdf", "png", "jpg", "jpeg", "gif", "webp", "docx", "xlsx", "pptx",
];

fn is_bidi_spoof_char(c: char) -> bool {
    ('\u{202A}'..='\u{202E}').contains(&c) || ('\u{2066}'..='\u{2069}').contains(&c)
}

fn detect_executable_magic(header: &[u8]) -> Option<&'static str> {
    if header.starts_with(b"MZ") {
        Some("PE/MZ executable header")
    } else if header.starts_with(b"\x7fELF") {
        Some("ELF executable header")
    } else if header.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || header.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || header.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || header.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || header.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
    {
        Some("Mach-O / fat binary header")
    } else if header.starts_with(b"#!") {
        Some("shebang script header (#!)")
    } else {
        None
    }
}

pub struct DownloadDropChecker;

impl DownloadDropChecker {
    fn scan_file(&self, path: &Path, _ctx: &InspectContext) -> Result<Vec<Finding>> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(_) => return Ok(Vec::new()),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Ok(Vec::new());
        }

        let mut findings = Vec::new();
        let Some(name_os) = path.file_name() else {
            return Ok(findings);
        };
        let name = name_os.to_string_lossy();

        // DD001: Bidi / Right-to-Left Override character in filename
        if let Some(bidi) = name.chars().find(|&c| is_bidi_spoof_char(c)) {
            findings.push(Finding {
                checker_id: self.id().into(),
                rule_id: "DD001".into(),
                severity: Severity::High,
                category: "bidi_filename_spoof".into(),
                title: "Filename contains Unicode bidirectional override spoofing character".into(),
                location: Some(path.display().to_string()),
                evidence: format!("U+{:04X} in {:?}", bidi as u32, name),
                recommendation: "Rename or quarantine this file; bidi overrides disguise executable extensions.".into(),
            });
        }

        // DD002: Double extension masquerading as document/media with executable suffix
        let lower_name = name.to_ascii_lowercase();
        let parts: Vec<&str> = lower_name.split('.').collect();
        if parts.len() >= 3 && !parts[parts.len() - 3].is_empty() {
            let outer_ext = parts[parts.len() - 2];
            let final_ext = parts[parts.len() - 1];
            if MASQUERADE_OUTER_EXTS.contains(&outer_ext)
                && DANGEROUS_FINAL_EXTS.contains(&final_ext)
            {
                findings.push(Finding {
                    checker_id: self.id().into(),
                    rule_id: "DD002".into(),
                    severity: Severity::High,
                    category: "double_extension_masquerade".into(),
                    title: format!(
                        "Double extension `.{outer_ext}.{final_ext}` masquerades as a document or media file"
                    ),
                    location: Some(path.display().to_string()),
                    evidence: name.to_string(),
                    recommendation: "Do not open double-extension files; verify provenance or quarantine.".into(),
                });
            }
        }

        // DD003: Magic-byte spoofing on benign binary document/image extensions
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let ext_lower = ext.to_ascii_lowercase();
            if BENIGN_DOC_IMAGE_EXTS.contains(&ext_lower.as_str()) {
                if let Ok(mut file) = File::open(path) {
                    let mut header = Vec::with_capacity(16);
                    if file.by_ref().take(16).read_to_end(&mut header).is_ok() {
                        if let Some(magic_kind) = detect_executable_magic(&header) {
                            findings.push(Finding {
                                checker_id: self.id().into(),
                                rule_id: "DD003".into(),
                                severity: Severity::Critical,
                                category: "magic_byte_spoof".into(),
                                title: format!(
                                    "File with `.{ext_lower}` extension actually starts with {magic_kind}"
                                ),
                                location: Some(path.display().to_string()),
                                evidence: format!("extension=.{ext_lower}, magic={magic_kind}"),
                                recommendation: "Quarantine immediately; file extension does not match executable binary/script header.".into(),
                            });
                        }
                    }
                }
            }
        }

        Ok(findings)
    }
}

impl Checker for DownloadDropChecker {
    fn id(&self) -> &'static str {
        "download_drop_checker"
    }

    fn category(&self) -> CheckerCategory {
        CheckerCategory::GeneralPc
    }

    fn supports(&self, target: &ScanTarget) -> bool {
        matches!(
            target,
            ScanTarget::File { .. } | ScanTarget::Directory { .. }
        )
    }

    fn inspect(&self, target: &ScanTarget, ctx: &InspectContext) -> Result<Vec<Finding>> {
        match target {
            ScanTarget::File { path, .. } => self.scan_file(path, ctx),
            ScanTarget::Directory { path, .. } => {
                let mut out = Vec::new();
                for entry in WalkDir::new(path)
                    .max_depth(DEFAULT_MAX_DIR_DEPTH)
                    .follow_links(false)
                    .into_iter()
                    .filter_entry(|e| e.file_name() != ".git")
                    .filter_map(|e| e.ok())
                {
                    if entry.file_type().is_file() {
                        if let Ok(hits) = self.scan_file(entry.path(), ctx) {
                            out.extend(hits);
                        }
                    }
                }
                Ok(out)
            }
            _ => Ok(Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn fixture(rel: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("tests/fixtures")
            .join(rel)
    }

    #[test]
    fn flags_double_extension_and_magic_spoof_fixtures() {
        let target = ScanTarget::Directory {
            path: fixture("general_pc/downloads"),
            tree_hash: "test".into(),
            file_count: 2,
        };
        let hits = DownloadDropChecker
            .inspect(&target, &InspectContext::default())
            .unwrap();
        assert!(hits.iter().any(|h| h.rule_id == "DD002"));
        assert!(hits.iter().any(|h| h.rule_id == "DD003"));
    }

    #[test]
    fn flags_bidi_rtlo_filename_dd001() {
        let dir = tempfile::tempdir().unwrap();
        let spoof = dir.path().join("invoice_\u{202E}gpj.exe");
        fs::write(&spoof, "harmless").unwrap();
        let target = ScanTarget::File {
            path: spoof,
            content_hash: "test".into(),
            size_bytes: 8,
        };
        let hits = DownloadDropChecker
            .inspect(&target, &InspectContext::default())
            .unwrap();
        assert!(hits.iter().any(|h| h.rule_id == "DD001"));
    }

    #[test]
    fn flags_binary_magic_headers_on_benign_extensions() {
        let dir = tempfile::tempdir().unwrap();
        let pe = dir.path().join("scan.jpg");
        fs::write(&pe, b"MZ\x90\x00not-a-jpeg").unwrap();
        let elf = dir.path().join("diagram.png");
        fs::write(&elf, b"\x7fELF\x02\x01\x01\x00").unwrap();
        let macho = dir.path().join("slides.pptx");
        fs::write(&macho, [0xCF, 0xFA, 0xED, 0xFE, 0x00, 0x00]).unwrap();

        let target = ScanTarget::Directory {
            path: dir.path().to_path_buf(),
            tree_hash: "test".into(),
            file_count: 3,
        };
        let hits = DownloadDropChecker
            .inspect(&target, &InspectContext::default())
            .unwrap();
        let dd003_count = hits.iter().filter(|h| h.rule_id == "DD003").count();
        assert_eq!(dd003_count, 3);
    }

    #[test]
    fn plain_text_and_csv_starting_with_shebang_or_mz_do_not_trigger_dd003_and_dotfile_dd002_works() {
        let dir = tempfile::tempdir().unwrap();
        let notes = dir.path().join("notes.txt");
        fs::write(&notes, "#!/bin/sh\necho example snippet in notes\n").unwrap();
        let csv = dir.path().join("countries.csv");
        fs::write(&csv, "MZ,Mozambique\nUS,United States\n").unwrap();
        let dot_double = dir.path().join(".invoice.pdf.exe");
        fs::write(&dot_double, "synthetic").unwrap();

        let hits = DownloadDropChecker
            .inspect(
                &ScanTarget::Directory {
                    path: dir.path().to_path_buf(),
                    tree_hash: "test".into(),
                    file_count: 3,
                },
                &InspectContext::default(),
            )
            .unwrap();
        assert!(
            !hits.iter().any(|h| h.rule_id == "DD003"),
            "unexpected DD003 on .txt/.csv: {hits:?}"
        );
        assert!(
            hits.iter()
                .any(|h| h.rule_id == "DD002" && h.evidence == ".invoice.pdf.exe"),
            "expected DD002 on .invoice.pdf.exe: {hits:?}"
        );
    }

    #[test]
    fn valid_pdf_and_benign_readme_produce_zero_findings() {
        let dir = tempfile::tempdir().unwrap();
        let valid_pdf = dir.path().join("statement.pdf");
        fs::write(&valid_pdf, b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n").unwrap();
        let pdf_hits = DownloadDropChecker
            .inspect(
                &ScanTarget::File {
                    path: valid_pdf,
                    content_hash: "test".into(),
                    size_bytes: 32,
                },
                &InspectContext::default(),
            )
            .unwrap();
        assert!(pdf_hits.is_empty());

        let benign_hits = DownloadDropChecker
            .inspect(
                &ScanTarget::Directory {
                    path: fixture("general_pc/benign"),
                    tree_hash: "test".into(),
                    file_count: 1,
                },
                &InspectContext::default(),
            )
            .unwrap();
        assert!(benign_hits.is_empty());
    }
}

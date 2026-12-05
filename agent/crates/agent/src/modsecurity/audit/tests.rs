use std::{
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
};

use super::*;

fn record(directory: &Path, sequence: usize, data: &[u8]) {
    let path = directory.join(format!("20261205-150500-{sequence:032x}"));
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(data)
        .unwrap();
}

fn fixture(site: &Path) -> (File, std::path::PathBuf) {
    let minute = site.join("20261205/20261205-1505");
    fs::create_dir_all(&minute).unwrap();
    for path in [site, minute.parent().unwrap(), &minute] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    (File::open(site).unwrap(), minute)
}

#[test]
fn pressure_retention_frees_space_for_new_events_and_keeps_other_sites_independent() {
    let temp = tempfile::tempdir().unwrap();
    let (first, minute) = fixture(&temp.path().join("first"));
    let (second, other) = fixture(&temp.path().join("second"));
    let uid = first.metadata().unwrap().uid();
    record(&other, 0, b"other site");
    for batch in 0..3 {
        // Both the file count and allocated blocks can force eviction.
        let start = batch * 200;
        for i in start..start + 180 {
            record(&minute, i, &[b'x'; 32768]);
        }
        let marker = start + 180;
        let path = minute.join(format!("20261205-150500-{marker:032x}"));
        record(&minute, marker, b"newest");
        let before = records(&first, uid, false).unwrap();
        assert!(before.iter().map(|file| file.allocated).sum::<u64>() > RETAIN_BYTES);
        retain(&first, uid).unwrap();
        let after = records(&first, uid, false).unwrap();
        assert!(after.len() <= RETAIN_FILES);
        assert!(after.iter().map(|file| file.allocated).sum::<u64>() <= RETAIN_BYTES);
        assert!(path.exists());
        assert_eq!(records(&second, uid, false).unwrap().len(), 1);
    }
    record(&minute, 9_999, b"after reclamation");
    let recent = read_records(&first, uid, |data| Some(data.to_vec())).unwrap();
    assert_eq!(recent[0], b"after reclamation");
    assert!(recent.len() <= READ_FILES);
    assert!(recent.iter().map(Vec::len).sum::<usize>() <= READ_BYTES as usize);
}

#[test]
fn reader_ignores_links_and_files_larger_than_its_record_budget() {
    let temp = tempfile::tempdir().unwrap();
    let (events, minute) = fixture(&temp.path().join("site"));
    let uid = events.metadata().unwrap().uid();
    record(&minute, 1, b"own event");
    record(&minute, 2, &vec![b'x'; RECORD_BYTES as usize + 1]);
    let inode = minute.join("20261205-150500-00000000000000000000000000000002");
    symlink(
        &inode,
        minute.join("20261205-150500-00000000000000000000000000000003"),
    )
    .unwrap();
    let foreign = temp.path().join("private");
    fs::write(&foreign, b"foreign").unwrap();
    fs::set_permissions(&foreign, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(
        &foreign,
        minute.join("20261205-150500-00000000000000000000000000000004"),
    )
    .unwrap();
    let recent = read_records(&events, uid, |data| Some(data.to_vec())).unwrap();
    assert_eq!(recent, [b"own event".to_vec()]);
}

// SPDX-License-Identifier: MIT
//! A vault on a space indexed in the device's own store: by name, path and content; changes, the trash, removal, and
//! nothing left once the vault is gone.

use kernoid_search::{Index, Language, Query, SearchOptions, spaces::StreamSource, vault::Vault};
use kernoid_spaces::store::Store;
use kernoid_spaces::vault::FileInfo;

fn ids(index: &Index<'_>, query: &str) -> Vec<String> {
    let results = index.search(&Query::parse(query).unwrap(), &SearchOptions::default()).unwrap();
    let mut names: Vec<String> = results.hits.into_iter().map(|h| h.id).collect();
    names.sort();
    names
}

#[test]
fn a_vault_by_name_path_and_content() {
    let mut streams = kernoid_spaces::vault::open(Store::in_memory().unwrap(), "laptop", None)
        .unwrap()
        .with_blobs(std::sync::Arc::new(kernoid_blob::MemoryBlobs::new()));
    let (space, _code) = streams.found_local(Some("Laptop"), Some("alice")).unwrap();
    kernoid_spaces::vault::rename_vault(&mut streams, &space, "Steuern").unwrap();
    let folder = kernoid_spaces::vault::make_directory(&mut streams, &space, None, "Belege 2026").unwrap();
    let text = FileInfo { media_type: Some("text/plain"), modified: Some("2026-03-01T10:00:00Z") };
    let invoice = kernoid_spaces::vault::put_file(
        &mut streams,
        &space,
        Some(folder.clone()),
        "rechnung-maerz.txt",
        "Rechnung für Herrn Müller über die Gärten".as_bytes(),
        text.clone(),
        None,
    )
    .unwrap();
    let photo = kernoid_spaces::vault::put_file(
        &mut streams,
        &space,
        None,
        "Urlaub.jpg",
        &[0xff, 0xd8, 0xff],
        FileInfo { media_type: Some("image/jpeg"), modified: None },
        None,
    )
    .unwrap();
    let id = |stream: &kernoid_crypt::stream::StreamId| kernoid_search::spaces::id(&space, stream);
    let languages = [Language::German, Language::English];

    {
        let index = Index::open(streams.store().connection(), "vaults", 1, &languages).unwrap();
        let vault = Vault::new(&streams, space.clone(), Some(Language::German));
        let round = index.update(&vault, &vault, 100).unwrap();
        assert_eq!((round.indexed, round.more), (3, false));
        // By name, by the directory it lies in, by content – with stems and spellings.
        assert_eq!(ids(&index, "urlaub"), [id(&photo)]);
        assert_eq!(ids(&index, "belege rechnung"), [id(&invoice)]);
        assert_eq!(ids(&index, "mueller garten"), [id(&invoice)]);
        assert_eq!(ids(&index, "kind:directory"), [id(&folder)]);
        assert_eq!(ids(&index, "type:image/jpeg"), [id(&photo)]);
        assert_eq!(ids(&index, "date:2026-03"), [id(&invoice)]);
        // Nothing changed: one query, nothing read.
        let round = index.update(&vault, &vault, 100).unwrap();
        assert_eq!((round.indexed, round.unchanged), (0, 0));
    }

    // Renamed, trashed, a new version, a file removed.
    kernoid_spaces::vault::rename(&mut streams, &space, None, folder.clone(), "Quittungen").unwrap();
    kernoid_spaces::vault::set_trashed(&mut streams, &space, None, photo.clone(), true).unwrap();
    kernoid_spaces::vault::put_file(
        &mut streams,
        &space,
        Some(folder.clone()),
        "",
        "Gutschrift statt Rechnung".as_bytes(),
        text,
        Some(invoice.clone()),
    )
    .unwrap();
    {
        let index = Index::open(streams.store().connection(), "vaults", 1, &languages).unwrap();
        let vault = Vault::new(&streams, space.clone(), Some(Language::German));
        let round = index.update(&vault, &vault, 100).unwrap();
        assert_eq!(round.indexed, 3);
        let mut both = vec![id(&folder), id(&invoice)];
        both.sort();
        assert_eq!(ids(&index, "quittungen"), both);
        assert!(ids(&index, "belege").is_empty());
        assert_eq!(ids(&index, "gutschrift"), [id(&invoice)]);
        assert!(ids(&index, "müller").is_empty());
        assert_eq!(ids(&index, "trashed:yes"), [id(&photo)]);
    }
    kernoid_spaces::vault::remove(&mut streams, &space, None, photo.clone()).unwrap();
    {
        let index = Index::open(streams.store().connection(), "vaults", 1, &languages).unwrap();
        let vault = Vault::new(&streams, space.clone(), None);
        assert_eq!(index.update(&vault, &vault, 100).unwrap().removed, 1);
        assert!(ids(&index, "urlaub").is_empty());
    }

    // The space forgotten: the next round leaves nothing of it – in the sealed store either.
    streams.forget(&space).unwrap();
    {
        let index = Index::open(streams.store().connection(), "vaults", 1, &languages).unwrap();
        let vault = Vault::new(&streams, space.clone(), None);
        index.update(&vault, &vault, 100).unwrap();
        assert!(index.is_empty().unwrap());
    }
    let bytes = streams.store_mut().to_bytes().unwrap();
    for word in ["Gutschrift", "gutschrift", "Quittungen", "quittung", "Urlaub", "urlaub", "rechnung", "statt"] {
        if let Some(at) = bytes.windows(word.len()).position(|w| w == word.as_bytes()) {
            panic!(
                "{word} left in the store: {:?}",
                String::from_utf8_lossy(&bytes[at.saturating_sub(200)..(at + 200).min(bytes.len())])
            );
        }
    }
}

#[test]
fn streams_of_spaces_as_a_source() {
    let mut streams = kernoid_spaces::vault::open(Store::in_memory().unwrap(), "laptop", None).unwrap();
    let (space, _) = streams.found_local(Some("Laptop"), Some("alice")).unwrap();
    let root = streams.space_stream(&space).unwrap();

    /// Every stream a document: the kinds of its events.
    struct Kinds<'a>(&'a kernoid_spaces::streams::Streams);
    impl kernoid_search::Indexer for Kinds<'_> {
        fn document(&self, id: &str) -> Result<Option<kernoid_search::Document>, kernoid_search::IndexError> {
            let (space, stream) = kernoid_search::spaces::parse_id(id).unwrap();
            let log =
                self.0.log(&space, &stream).map_err(|e| kernoid_search::IndexError::Indexer(e.to_string()))?.shown;
            let text: Vec<String> = log.ordered().into_iter().map(|(_, e)| e.kind.clone()).collect();
            Ok(Some(kernoid_search::Document {
                id: id.into(),
                scope: space.as_str().into(),
                fields: vec![kernoid_search::Field::new("kinds", text.join(" "), kernoid_search::Weight::Normal, None)],
                ..Default::default()
            }))
        }
    }
    streams.write(&space, &root, &serde_json::json!({"kind": "greeting"})).unwrap();
    let languages = [Language::English];
    {
        let index = Index::open(streams.store().connection(), "events", 1, &languages).unwrap();
        let round = index.update(&StreamSource::all(&streams), &Kinds(&streams), 100).unwrap();
        assert!(round.indexed >= 1);
        assert_eq!(ids(&index, "greeting").len(), 1);
        assert_eq!(index.update(&StreamSource::all(&streams), &Kinds(&streams), 100).unwrap().indexed, 0);
    }
    streams.write(&space, &root, &serde_json::json!({"kind": "farewell"})).unwrap();
    {
        let index = Index::open(streams.store().connection(), "events", 1, &languages).unwrap();
        assert_eq!(index.update(&StreamSource::all(&streams), &Kinds(&streams), 100).unwrap().indexed, 1);
        assert_eq!(ids(&index, "greeting farewell").len(), 1);
    }
    streams.forget(&space).unwrap();
    let index = Index::open(streams.store().connection(), "events", 1, &languages).unwrap();
    index.update(&StreamSource::all(&streams), &Kinds(&streams), 100).unwrap();
    assert!(index.is_empty().unwrap());
}

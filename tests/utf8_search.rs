mod common;

use wardmem::index::SearchQuery;
use wardmem::TrustLevel;

use common::draft_write;

fn search(env: &common::TestEnv, query: &str) -> Vec<wardmem::SearchHit> {
    env.store
        .search(&SearchQuery {
            query: query.to_string(),
            namespace: Some("borisoff".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: None,
            limit: 10,
        })
        .expect("search")
}

#[test]
fn cyrillic_search_and_snippets_do_not_panic() {
    let mut env = common::TestEnv::new();
    let notes = [
        (
            "Единая точка общения",
            "Контекст до совпадения. Единая точка общения запрет переключения. Хвост после совпадения чтобы сниппет обрезался по байтам и раньше паниковал на кириллице.",
            "Единая точка общения запрет переключения",
        ),
        (
            "Язык владельца",
            "Служебная шапка. Язык общения и часовой пояс владельца задаются явно: русский и Europe/Moscow. Дополнительный хвост нужен чтобы сниппет не захватил всю запись.",
            "Язык общения и часовой пояс владельца",
        ),
        (
            "Mixed scripts",
            "Intro 🚀 then emoji. Смешанный текст with CJK 日本語 and punctuation «ёлочки» — хвост после маркера чтобы окно сниппета пересекло многобайтовые символы и не упало.",
            "Смешанный текст",
        ),
    ];

    for (title, body, _) in notes {
        env.store
            .write(draft_write("borisoff", title, body))
            .unwrap_or_else(|err| panic!("write `{title}` failed: {err}"));
    }

    for (title, _, query) in notes {
        let hits = search(&env, query);
        assert!(
            !hits.is_empty(),
            "expected a hit for query `{query}` in `{title}`"
        );
        let hit = hits
            .iter()
            .find(|hit| hit.title == title)
            .unwrap_or_else(|| panic!("missing hit `{title}` for `{query}`"));
        assert!(
            !hit.snippet.is_empty(),
            "empty snippet for `{title}` / `{query}`"
        );
        let stored = env.store.get(&hit.id).expect("stored note");
        assert!(
            stored.body.replace('\n', " ").contains(&hit.snippet),
            "snippet {:?} is not valid stored text for `{title}`",
            hit.snippet
        );
        assert!(std::str::from_utf8(hit.snippet.as_bytes()).is_ok());
    }
}

#[test]
fn x_status_url_can_be_stored_and_found() {
    let mut env = common::TestEnv::new();
    let body = "See https://x.com/DavydBorisovA/status/2120600378601254955 for the thread.";
    env.store
        .write(draft_write("borisoff", "X post", body))
        .expect("long status IDs must not trip WM-PII-PHONE");
    let hits = search(&env, "DavydBorisovA");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].snippet.contains("DavydBorisovA") || hits[0].snippet.contains("https"));
}

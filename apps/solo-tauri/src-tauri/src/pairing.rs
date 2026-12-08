//! Direct pairing link & `codync-host pair --json` parser matching `apps/desktop/src/shared/direct.ts`.
//!
//! Hard security rule: Codync Solo NEVER uses or stores any `cloud` field from pairing links.

use crate::crypto::{computer_id, unb64url_n};
use serde::{Deserialize, Serialize};
use url::Url;

pub const NETWORK_INVITE_ERROR: &str = "That's a computer-to-computer network invite (codync-network:), not a device pairing link. Run `codync-host pair --json` on the remote computer and paste its output here.";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DirectComputer {
    pub id: String,
    pub name: String,
    pub sign_key: String,
    #[serde(default)]
    pub box_key: Option<String>,
    pub urls: Vec<String>,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub color: Option<String>,
    pub paired_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectPairingInput {
    pub link: String,
    #[serde(default)]
    pub address_override: Option<String>,
}

/// Parsed direct-only pairing request. Note: any `cloud` query parameter is intentionally stripped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectPairingPreview {
    pub computer_id: String,
    pub name: String,
    pub sign_key: String,
    pub box_key: Option<String>,
    pub code: String,
    pub urls: Vec<String>,
}

pub fn is_b64url_of_len(value: &str, expected_bytes: usize) -> bool {
    if value.is_empty()
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    let rem = value.len() % 4;
    if rem == 1 {
        return false;
    }
    (value.len() * 3) / 4 == expected_bytes
}

/// Normalizes a direct host address to canonical `http://host[:port]` or `https://host[:port]`.
pub fn normalize_direct_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let has_scheme = trimmed
        .find("://")
        .is_some_and(|idx| idx > 0 && trimmed[..idx].bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')));
    let with_scheme = if has_scheme {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let parsed = Url::parse(&with_scheme).ok()?;
    let host = parsed.host_str()?;
    if host.is_empty() {
        return None;
    }
    let protocol = match parsed.scheme() {
        "http" | "ws" => "http",
        "https" | "wss" => "https",
        _ => return None,
    };
    match parsed.port() {
        Some(port) => Some(format!("{protocol}://{host}:{port}")),
        None => Some(format!("{protocol}://{host}")),
    }
}

/// Deduplicates and normalizes a list of direct URLs while preserving order.
pub fn normalize_direct_urls<I, S>(urls: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out = Vec::new();
    for raw in urls {
        if let Some(norm) = normalize_direct_url(raw.as_ref()) {
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    out
}

/// Converts a direct HTTP(S) base URL to `ws(s)://<host>/channel?v=1`.
pub fn to_channel_url(base_url: &str) -> Option<String> {
    let norm = normalize_direct_url(base_url)?;
    let mut url = Url::parse(&format!("{norm}/channel?v=1")).ok()?;
    let ws_scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    url.set_scheme(ws_scheme).ok()?;
    Some(url.to_string())
}

/// Merges host-reported URLs into saved URLs while keeping user-pinned addresses first.
pub fn merge_direct_urls(saved: &[String], reported: &[String]) -> Vec<String> {
    normalize_direct_urls(saved.iter().chain(reported.iter()))
}

fn unwrap_outer(text: &str) -> String {
    let mut s = text.trim().to_string();
    let pairs = [
        ('"', '"'),
        ('\'', '\''),
        ('`', '`'),
        ('<', '>'),
        ('(', ')'),
    ];
    loop {
        let mut changed = false;
        if s.len() >= 2 {
            for (open, close) in pairs {
                if s.starts_with(open) && s.ends_with(close) {
                    s = s[open.len_utf8()..s.len() - close.len_utf8()]
                        .trim()
                        .to_string();
                    changed = true;
                    break;
                }
            }
        }
        if !changed {
            break;
        }
    }
    s
}

fn starts_with_codync_scheme(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("codync://") || lower.starts_with("codync-dev://")
}

fn contains_network_invite(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let mut search_from = 0;
    while let Some(pos) = lower[search_from..].find("codync-network:") {
        let abs = search_from + pos;
        let boundary_ok = abs == 0
            || !lower.as_bytes()[abs - 1].is_ascii_alphanumeric()
                && lower.as_bytes()[abs - 1] != b'_'
                && lower.as_bytes()[abs - 1] != b'-';
        if boundary_ok {
            return true;
        }
        search_from = abs + "codync-network:".len();
    }
    false
}

fn extract_embedded_pair_url(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    for prefix in ["codync://pair?", "codync-dev://pair?"] {
        let mut search_from = 0;
        while let Some(pos) = lower[search_from..].find(prefix) {
            let abs = search_from + pos;
            let boundary_ok = abs == 0
                || (!text.as_bytes()[abs - 1].is_ascii_alphanumeric()
                    && text.as_bytes()[abs - 1] != b'_'
                    && text.as_bytes()[abs - 1] != b'-');
            if boundary_ok {
                let tail = &text[abs..];
                let end = tail
                    .find(|c: char| {
                        c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | ')' | '}' | ']')
                    })
                    .unwrap_or(tail.len());
                let raw = tail[..end].trim_end_matches([',', '.', ';']);
                if !raw.is_empty() {
                    return Some(raw.to_string());
                }
            }
            search_from = abs + prefix.len();
        }
    }
    None
}

fn parse_embedded_json_pairing(text: &str) -> Option<(String, Vec<String>)> {
    let mut candidates = Vec::new();
    if text.starts_with('{') && text.ends_with('}') {
        candidates.push(text);
    }

    let mut depth = 0usize;
    let mut start: Option<usize> = None;
    let mut in_string = false;
    let mut escaped = false;

    for (idx, ch) in text.char_indices() {
        if depth == 0 {
            if ch == '{' {
                start = Some(idx);
                depth = 1;
                in_string = false;
                escaped = false;
            }
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    if let Some(s) = start {
                        let slice = &text[s..=idx];
                        if slice != text {
                            candidates.push(slice);
                        }
                    }
                    start = None;
                }
            }
            _ => {}
        }
    }

    let mut fallback = None;
    for candidate in candidates {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(candidate) else {
            continue;
        };
        let Some(obj) = value.as_object() else {
            continue;
        };
        let raw_link = obj
            .get("pairingUrl")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                obj.get("url")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let Some(link) = raw_link else {
            continue;
        };
        let urls = obj
            .get("urls")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let hit = (link.to_string(), urls);
        if starts_with_codync_scheme(&hit.0) {
            return Some(hit);
        }
        if fallback.is_none() {
            fallback = Some(hit);
        }
    }
    fallback
}

fn extract_pairing_candidate(trimmed: &str) -> Option<(String, Vec<String>)> {
    if let Some((link, urls)) = parse_embedded_json_pairing(trimmed) {
        if starts_with_codync_scheme(&link) {
            return Some((link, urls));
        }
        let unwrapped = unwrap_outer(trimmed);
        if starts_with_codync_scheme(&unwrapped) && !unwrapped.contains(['\r', '\n']) {
            return Some((unwrapped, Vec::new()));
        }
        if let Some(embedded) = extract_embedded_pair_url(trimmed) {
            return Some((embedded, Vec::new()));
        }
        return Some((link, urls));
    }

    let unwrapped = unwrap_outer(trimmed);
    if starts_with_codync_scheme(&unwrapped) && !unwrapped.contains(['\r', '\n']) {
        return Some((unwrapped, Vec::new()));
    }

    if let Some(embedded) = extract_embedded_pair_url(trimmed) {
        return Some((embedded, Vec::new()));
    }

    None
}

fn parse_candidate(
    candidate: &str,
    extra_urls: &[String],
    address_override: Option<&str>,
) -> Result<DirectPairingPreview, String> {
    let url = Url::parse(candidate).map_err(|_| {
        "That doesn't look like a Codync pairing link or pair --json output.".to_string()
    })?;
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme == "codync-network" {
        return Err(NETWORK_INVITE_ERROR.to_string());
    }
    if scheme != "codync" && scheme != "codync-dev" {
        return Err("Expected a codync://pair link.".to_string());
    }
    let route = url
        .host_str()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| url.path().trim_start_matches('/'))
        .to_ascii_lowercase();
    if route != "pair" {
        return Err("Expected a codync://pair link.".to_string());
    }

    let param = |key: &str| -> Option<String> {
        url.query_pairs()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    };

    let version = param("v");
    if version.as_deref() != Some("4") && version.as_deref() != Some("3") {
        return Err(
            "This pairing link version is not supported. Update Codync on the remote computer."
                .to_string(),
        );
    }

    let name = param("name").unwrap_or_default().trim().to_string();
    let computer_id_str = param("id").unwrap_or_default().trim().to_string();
    let sign_key = param("sk").unwrap_or_default().trim().to_string();
    let raw_box_key = param("bk").unwrap_or_default().trim().to_string();
    let box_key = (!raw_box_key.is_empty()).then_some(raw_box_key);
    let code = param("code").unwrap_or_default().trim().to_string();

    if name.is_empty()
        || computer_id_str.is_empty()
        || sign_key.is_empty()
        || code.is_empty()
    {
        return Err("The pairing link is incomplete.".to_string());
    }

    if !is_b64url_of_len(&computer_id_str, 16)
        || !is_b64url_of_len(&sign_key, 32)
        || box_key
            .as_deref()
            .is_some_and(|bk| !is_b64url_of_len(bk, 32))
        || !is_b64url_of_len(&code, 16)
    {
        return Err("The pairing link contains invalid keys or code.".to_string());
    }

    // Cryptographically verify id == SHA-256(sign_key)[0..16].
    let sign_pub = unb64url_n::<32>(&sign_key)
        .map_err(|_| "The pairing link contains invalid keys or code.".to_string())?;
    if computer_id(&sign_pub) != computer_id_str {
        return Err("The pairing link identity does not match its signing key.".to_string());
    }

    let raw_urls: Vec<String> = param("urls")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();

    let mut override_list = Vec::new();
    if let Some(override_raw) = address_override.map(str::trim).filter(|s| !s.is_empty()) {
        let Some(norm) = normalize_direct_url(override_raw) else {
            return Err("The custom host address is not a valid host:port or URL.".to_string());
        };
        override_list.push(norm);
    }

    // Strictly direct LAN/Tailscale URLs only; any `cloud` query parameter is ignored/stripped.
    let urls = normalize_direct_urls(
        override_list
            .iter()
            .chain(raw_urls.iter())
            .chain(extra_urls.iter()),
    );
    if urls.is_empty() {
        return Err(
            "No direct network address found. Enter the remote host address (e.g. 192.168.1.10:19222)."
                .to_string(),
        );
    }

    Ok(DirectPairingPreview {
        computer_id: computer_id_str,
        name,
        sign_key,
        box_key,
        code,
        urls,
    })
}

/// Parses a v4 (or legacy v3) pairing link (`codync://pair?v=4&...`) or raw `codync-host pair --json` output.
pub fn parse_pairing_link(
    raw: &str,
    address_override: Option<&str>,
) -> Result<DirectPairingPreview, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "Paste a pairing link or codync-host pair --json output from the remote computer."
                .to_string(),
        );
    }

    let extracted = extract_pairing_candidate(trimmed);
    let had_extracted = extracted.is_some();
    let (candidate, extra_urls) = match extracted {
        Some((c, u)) => (c, u),
        None => (unwrap_outer(trimmed), Vec::new()),
    };

    if candidate.to_ascii_lowercase().starts_with("codync-network:")
        || (!had_extracted && contains_network_invite(trimmed))
    {
        return Err(NETWORK_INVITE_ERROR.to_string());
    }

    let primary = parse_candidate(&candidate, &extra_urls, address_override);
    if primary.is_ok() {
        return primary;
    }

    let stripped = candidate.trim_end_matches([',', '.', ';']);
    if stripped != candidate {
        let retried = parse_candidate(stripped, &extra_urls, address_override);
        if retried.is_ok() {
            return retried;
        }
    }

    primary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{b64url, DeviceKey};

    fn sample_v4_link(with_cloud: bool) -> (String, String, String) {
        let key = DeviceKey::from_seed([0x01; 32]);
        let sk = b64url(key.public_bytes());
        let cid = computer_id(key.public_bytes());
        let code = b64url(&[0x03; 16]);
        let cloud_part = if with_cloud {
            "&cloud=https%3A%2F%2Fapi.codync.dev"
        } else {
            ""
        };
        let url = format!(
            "codync://pair?v=4&name=Studio%20Mac&id={cid}&sk={sk}&code={code}&urls=http%3A%2F%2F192.168.1.50%3A19222,http%3A%2F%2F100.64.0.9%3A19222{cloud_part}"
        );
        (url, cid, sk)
    }

    fn sample_v3_link(with_cloud: bool) -> (String, String, String, String) {
        let key = DeviceKey::from_seed([0x01; 32]);
        let sk = b64url(key.public_bytes());
        let cid = computer_id(key.public_bytes());
        let bk = b64url(&[0x02; 32]);
        let code = b64url(&[0x03; 16]);
        let cloud_part = if with_cloud {
            "&cloud=https%3A%2F%2Fapi.codync.dev"
        } else {
            ""
        };
        let url = format!(
            "codync://pair?v=3&name=Studio%20Mac&id={cid}&sk={sk}&bk={bk}&code={code}&urls=http%3A%2F%2F192.168.1.50%3A19222,http%3A%2F%2F100.64.0.9%3A19222{cloud_part}"
        );
        (url, cid, sk, bk)
    }

    #[test]
    fn parses_v4_link_without_box_key_and_strips_cloud_field() {
        let (link, cid, sk) = sample_v4_link(true);
        let preview = parse_pairing_link(&link, None).expect("valid v4 link");
        assert_eq!(preview.computer_id, cid);
        assert_eq!(preview.sign_key, sk);
        assert_eq!(preview.box_key, None);
        assert_eq!(preview.name, "Studio Mac");
        assert_eq!(
            preview.urls,
            vec!["http://192.168.1.50:19222", "http://100.64.0.9:19222"]
        );
        // Ensure cloud URL never leaks into direct URLs.
        assert!(!preview.urls.iter().any(|u| u.contains("codync.dev")));
    }

    #[test]
    fn parses_v3_link_with_box_key_and_strips_cloud_field() {
        let (link, cid, sk, bk) = sample_v3_link(true);
        let preview = parse_pairing_link(&link, None).expect("valid v3 link");
        assert_eq!(preview.computer_id, cid);
        assert_eq!(preview.sign_key, sk);
        assert_eq!(preview.box_key.as_deref(), Some(bk.as_str()));
        assert_eq!(preview.name, "Studio Mac");
        assert_eq!(
            preview.urls,
            vec!["http://192.168.1.50:19222", "http://100.64.0.9:19222"]
        );
        assert!(!preview.urls.iter().any(|u| u.contains("codync.dev")));
    }

    #[test]
    fn rejects_unsupported_pairing_link_versions_and_bad_bk() {
        let (v4, _, _) = sample_v4_link(false);
        let v2 = v4.replace("v=4", "v=2");
        assert!(parse_pairing_link(&v2, None)
            .unwrap_err()
            .contains("version is not supported"));
        let v5 = v4.replace("v=4", "v=5");
        assert!(parse_pairing_link(&v5, None)
            .unwrap_err()
            .contains("version is not supported"));
        let bad_bk = format!("{v4}&bk=short");
        assert!(parse_pairing_link(&bad_bk, None)
            .unwrap_err()
            .contains("invalid keys or code"));
    }

    #[test]
    fn parses_raw_pair_json_with_surrounding_terminal_noise_and_override() {
        let (link, cid, _) = sample_v4_link(true);
        let terminal = format!(
            "$ codync-host pair --json\n{{\"pairingUrl\":\"{link}\",\"urls\":[\"http://100.100.1.2:19222\"]}}\nDone!"
        );
        let preview =
            parse_pairing_link(&terminal, Some("192.168.1.99:19222")).expect("valid json pairing");
        assert_eq!(preview.computer_id, cid);
        assert_eq!(preview.box_key, None);
        assert_eq!(
            preview.urls,
            vec![
                "http://192.168.1.99:19222",
                "http://192.168.1.50:19222",
                "http://100.64.0.9:19222",
                "http://100.100.1.2:19222",
            ]
        );
    }

    #[test]
    fn rejects_codync_network_invite_with_clear_guidance() {
        let err = parse_pairing_link("codync-network:eyJ2IjoxfQ", None).unwrap_err();
        assert_eq!(err, NETWORK_INVITE_ERROR);
    }

    #[test]
    fn rejects_mismatched_computer_id_and_sign_key() {
        let (link, _, _) = sample_v4_link(false);
        let bad_cid = b64url(&[0xff; 16]);
        let tampered = link.replace(
            &computer_id(DeviceKey::from_seed([0x01; 32]).public_bytes()),
            &bad_cid,
        );
        let err = parse_pairing_link(&tampered, None).unwrap_err();
        assert!(err.contains("identity does not match"));
    }

    #[test]
    fn normalizes_and_converts_channel_urls() {
        assert_eq!(
            normalize_direct_url("100.64.0.2:19222").as_deref(),
            Some("http://100.64.0.2:19222")
        );
        assert_eq!(
            to_channel_url("https://mini.tailnet.ts.net").as_deref(),
            Some("wss://mini.tailnet.ts.net/channel?v=1")
        );
        assert_eq!(
            to_channel_url("http://192.168.1.10:19222").as_deref(),
            Some("ws://192.168.1.10:19222/channel?v=1")
        );
    }
}

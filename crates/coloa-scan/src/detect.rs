//! Finds sensitive content in text.

use std::collections::HashSet;
use std::sync::LazyLock;

use anyhow::Result;
use coloa_common::config::Rule;
use coloa_common::label::Level;
use regex::Regex;

use crate::{Hit, Report};

/// Increase this when a change here or in `extract` can change the level of a
/// file. It makes the daemon scan every file again.
const BUILTIN_VERSION: u32 = 1;

/// Personal data becomes secret at this many different numbers.
const BULK: usize = 20;

/// How far from a citizen ID number a keyword may be, in characters.
const CONTEXT: usize = 80;

const CITIZEN_ID_KEYWORDS: [&str; 8] = [
    "cccd",
    "cmnd",
    "căn cước",
    "can cuoc",
    "chứng minh nhân dân",
    "chung minh nhan dan",
    "định danh cá nhân",
    "dinh danh ca nhan",
];

// `(?-u:\b)` is an ASCII word boundary. It is faster on Vietnamese text than
// the Unicode one.
static KEY_BEGIN: LazyLock<Regex> =
    LazyLock::new(|| regex(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"));
static AWS_KEY: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?-u:\b)(?:AKIA|ASIA)[A-Z2-7]{16}(?-u:\b)"));
static GITHUB_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?-u:\b)(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})(?-u:\b)",
    )
});
static CARD: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?-u:\b)(?:[0-9]{13,19}|[0-9]{4}(?:[ -][0-9]{4}){3}(?:[ -][0-9]{3})?|[0-9]{4}[ -][0-9]{6}[ -][0-9]{5})(?-u:\b)",
    )
});
static CITIZEN_ID: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?-u:\b)0[0-9]{2}[0-3][0-9]{8}(?-u:\b)"));

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("built-in pattern is valid")
}

/// The built-in detectors together with the administrator's rules.
pub struct Scanner {
    rules: Vec<(Rule, Regex)>,
}

impl Scanner {
    pub fn new(rules: &[Rule]) -> Result<Self> {
        for pattern in [&KEY_BEGIN, &AWS_KEY, &GITHUB_TOKEN, &CARD, &CITIZEN_ID] {
            LazyLock::force(pattern);
        }
        let rules = rules
            .iter()
            .map(|rule| Ok((rule.clone(), Regex::new(&rule.regex)?)))
            .collect::<Result<_>>()?;
        Ok(Self { rules })
    }

    pub(crate) fn detect(&self, text: &str) -> Report {
        let mut hits = Vec::new();
        let mut add = |rule: &str, count: usize, level: Level| {
            if count > 0 {
                hits.push(Hit {
                    rule: rule.to_owned(),
                    count,
                    level,
                });
            }
        };
        let bulk = |count: usize| {
            if count >= BULK {
                Level::Secret
            } else {
                Level::Confidential
            }
        };

        add("private-key", private_keys(text), Level::Secret);
        let aws = AWS_KEY.find_iter(text);
        // AWS uses keys that end like this in its documentation.
        let aws = aws.filter(|key| !key.as_str().ends_with("EXAMPLE"));
        add("aws-access-key", aws.count(), Level::Secret);
        let github = GITHUB_TOKEN.find_iter(text).count();
        add("github-token", github, Level::Secret);
        let cards = cards(text);
        add("payment-card", cards, bulk(cards));
        let ids = citizen_ids(text);
        add("citizen-id", ids, bulk(ids));

        for (rule, regex) in &self.rules {
            let count = regex.find_iter(text).count();
            if count >= rule.min_count.get() as usize {
                add(&rule.name, count, rule.level);
            }
        }

        let level = hits.iter().map(|hit| hit.level).max();
        Report {
            level: level.unwrap_or(Level::Public),
            hits,
        }
    }
}

/// Identifies the built-in detectors and these rules. Never 0, which marks a
/// label that must be replaced by the next scan.
pub fn rules_id(rules: &[Rule]) -> u32 {
    let mut id = 0x811c_9dc5; // FNV-1a: stable across builds, unlike std's hasher.
    let mut add = |bytes: &[u8]| {
        for &byte in bytes {
            id = (id ^ u32::from(byte)).wrapping_mul(0x0100_0193);
        }
    };
    add(&BUILTIN_VERSION.to_le_bytes());
    for rule in rules {
        for text in [&rule.name, &rule.regex] {
            add(&(text.len() as u64).to_le_bytes());
            add(text.as_bytes());
        }
        add(&rule.min_count.get().to_le_bytes());
        add(&[rule.level as u8]);
    }
    id.max(1)
}

fn private_keys(text: &str) -> usize {
    // Far more than the largest key in use.
    const MAX_BODY: usize = 64 * 1024;
    KEY_BEGIN
        .find_iter(text)
        .filter(|begin| {
            let rest = &text[begin.end()..text.floor_char_boundary(begin.end() + MAX_BODY)];
            rest.find("-----END ").is_some_and(|end| {
                // A real key has at least one long line of base64. Documents
                // about keys have "..." or a shortened line instead.
                rest[..end]
                    .split(|c: char| !(c.is_ascii_alphanumeric() || "+/=".contains(c)))
                    .any(|line| line.len() >= 40)
            })
        })
        .count()
}

/// Number of different payment card numbers.
fn cards(text: &str) -> usize {
    let mut found = HashSet::new();
    for candidate in CARD.find_iter(text) {
        let (before, after) = (&text[..candidate.start()], &text[candidate.end()..]);
        // The digits after a decimal point are not a card number.
        if before.ends_with('.') {
            continue;
        }
        // Nor are four numbers from a longer series, such as coordinates.
        let grouped = candidate.as_str().contains([' ', '-']);
        let in_series =
            digits_before(before) >= 3 || digits_after(after) >= 4 || ends_with_letter(before);
        if grouped && in_series {
            continue;
        }
        let mut digits = candidate.as_str().replace([' ', '-'], "");
        if !is_card(&digits) && digits.len() < candidate.len() && digits.len() == 19 {
            // Four groups of four, followed by the three-digit security code.
            digits.truncate(16);
        }
        if is_card(&digits) {
            found.insert(digits);
        }
    }
    found.len()
}

/// Whether the last word is a single letter, such as the "Q" that draws a curve
/// in "Q 4801 2998 4894 2998" (SVG).
fn ends_with_letter(text: &str) -> bool {
    let word = text.strip_suffix(' ').unwrap_or_default().as_bytes();
    match word {
        [.., before, last] => last.is_ascii_alphabetic() && before.is_ascii_whitespace(),
        [last] => last.is_ascii_alphabetic(),
        [] => false,
    }
}

/// Length of the number that ends one separator before the end of `text`.
fn digits_before(text: &str) -> usize {
    let number = text.strip_suffix([' ', '-']).unwrap_or_default();
    let digits = number.bytes().rev().take_while(u8::is_ascii_digit);
    digits.count()
}

/// Length of the number that starts one separator after the start of `text`.
fn digits_after(text: &str) -> usize {
    let number = text.strip_prefix([' ', '-']).unwrap_or_default();
    number.bytes().take_while(u8::is_ascii_digit).count()
}

fn is_card(digits: &str) -> bool {
    let prefix = |len: usize| digits[..len].parse::<u32>().unwrap_or(0);
    let known = match digits.len() {
        // Visa, also with 13 and 19 digits.
        13 => prefix(1) == 4,
        // American Express.
        15 => matches!(prefix(2), 34 | 37),
        16 | 19 => {
            prefix(1) == 4 // Visa
                || matches!(prefix(2), 51..=55 | 62 | 65) // Mastercard, UnionPay, Discover
                || matches!(prefix(4), 2221..=2720 | 3528..=3589 | 6011 | 9704) // Mastercard, JCB, Discover, Napas
        }
        _ => false,
    };
    known && luhn(digits)
}

fn luhn(digits: &str) -> bool {
    let sum: u32 = digits
        .bytes()
        .rev()
        .enumerate()
        .map(|(i, digit)| {
            let digit = u32::from(digit - b'0');
            match i % 2 {
                0 => digit,
                _ if digit > 4 => digit * 2 - 9,
                _ => digit * 2,
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Number of different citizen ID (CCCD) numbers.
///
/// Any 12 digits may look like one, so at least one of them must be close to a
/// keyword. In a list the keyword is only in the header, so then the other
/// numbers count too.
fn citizen_ids(text: &str) -> usize {
    let mut found = HashSet::new();
    let mut context = false;
    for number in CITIZEN_ID.find_iter(text) {
        let province = &number.as_str()[..3];
        if !("001"..="096").contains(&province) {
            continue;
        }
        context = context || near_keyword(text, number.start(), number.end());
        found.insert(number.as_str());
    }
    if context { found.len() } else { 0 }
}

fn near_keyword(text: &str, start: usize, end: usize) -> bool {
    let from = text[..start]
        .char_indices()
        .rev()
        .take(CONTEXT)
        .last()
        .map_or(start, |(i, _)| i);
    let to = text[end..]
        .char_indices()
        .nth(CONTEXT)
        .map_or(text.len(), |(i, _)| end + i);
    let around = text[from..to].to_lowercase();
    CITIZEN_ID_KEYWORDS.iter().any(|word| around.contains(word))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU32;

    // Fake secrets are put together at run time, so that secret scanners do not
    // report this file.
    fn pem(kind: &str, body: &str) -> String {
        format!("-----BEGIN {kind}PRIVATE KEY-----\n{body}\n-----END {kind}PRIVATE KEY-----\n")
    }

    fn detect(text: &str) -> Report {
        Scanner::new(&[]).unwrap().detect(text)
    }

    /// Rule names and counts.
    fn hits(text: &str) -> Vec<(String, usize)> {
        let hits = detect(text).hits.into_iter();
        hits.map(|hit| (hit.rule, hit.count)).collect()
    }

    fn one(rule: &str, count: usize) -> Vec<(String, usize)> {
        vec![(rule.to_owned(), count)]
    }

    #[track_caller]
    fn clean(text: &str) {
        assert_eq!(hits(text), [], "{text}");
    }

    /// A Visa number with a correct check digit.
    fn card(n: u32) -> String {
        let base = format!("4000{n:011}");
        (0..10)
            .map(|digit| format!("{base}{digit}"))
            .find(|number| luhn(number))
            .unwrap()
    }

    #[test]
    fn private_keys() {
        let line = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDZ".to_string();
        let body = format!("{line}\n{line}");
        for kind in ["", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "] {
            let text = format!("key:\n{}", pem(kind, &body));
            assert_eq!(hits(&text), one("private-key", 1), "{kind}");
            assert_eq!(detect(&text).level, Level::Secret);
        }
        // Inside JSON, line breaks are written as \n.
        let json = pem("", &body).replace('\n', "\\n");
        assert_eq!(hits(&json), one("private-key", 1));
        assert_eq!(hits(&pem("", &body).repeat(2)), one("private-key", 2));

        clean(&pem("RSA ", "..."));
        clean(&pem("RSA ", "MIIEowIBAAKCAQEA..."));
        clean(&pem("", &body).replace("PRIVATE", "PUBLIC"));
        clean(&pem("", &body).replace("-----END", "-----"));
    }

    #[test]
    fn tokens() {
        let aws = format!("id = {}{}", "AKIA", "Q3EGRY7ZKLMN2PXW");
        assert_eq!(hits(&aws), one("aws-access-key", 1));
        assert_eq!(detect(&aws).level, Level::Secret);
        clean(&format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE"));
        clean(&format!("X{}{}", "AKIA", "Q3EGRY7ZKLMN2PXW"));
        clean(&format!("{}{}", "AKIA", "Q3EGRY7ZKLMN2PXWA"));

        let github = format!("{}{}", "ghp_", "a1B2".repeat(9));
        assert_eq!(hits(&github), one("github-token", 1));
        let fine_grained = format!("{}{}_{}", "github_pat_", "a".repeat(22), "b".repeat(59));
        assert_eq!(hits(&fine_grained), one("github-token", 1));
        clean(&format!("{}{}", "ghp_", "a1B2".repeat(8)));
    }

    #[test]
    fn payment_cards() {
        for number in [
            "4111111111111111",
            "4111 1111 1111 1111",
            "4111-1111-1111-1111",
            "số thẻ4111111111111111,",
            "4111 1111 1111 1111 123",
            "4111111111111111 12/27",
            "4111 1111 1111 1111 12/27",
            "7 4111 1111 1111 1111",
            "5500005555555559",
            "2221000000000009",
            "3782 822463 10005",
            "3530111333300000",
        ] {
            assert_eq!(hits(number), one("payment-card", 1), "{number}");
        }
        clean("4111111111111112"); // Wrong check digit.
        clean("1111111111111117"); // Unknown issuer.
        clean("0.4111111111111111");
        clean("a4111111111111111");
        clean("350 4111 1111 1111 1111"); // Coordinates in a drawing.
        clean("4111 1111 1111 1111 2030");
        clean("Q 4111 1111 1111 1111 ");
        clean("41111111111111111111");
        clean("1700000000000"); // A timestamp in milliseconds.
    }

    #[test]
    fn payment_cards_in_bulk_are_secret() {
        let list = |n| (0..n).map(card).collect::<Vec<_>>().join("\n");
        assert_eq!(detect(&list(19)).level, Level::Confidential);
        assert_eq!(detect(&list(20)).level, Level::Secret);
        // The same number many times is still one card.
        let repeated = format!("{}\n", card(1)).repeat(50);
        assert_eq!(detect(&repeated).level, Level::Confidential);
        assert_eq!(hits(&repeated), one("payment-card", 1));
    }

    #[test]
    fn citizen_ids() {
        for text in [
            "Số CCCD: 001200000001",
            "001200000001 là số căn cước của khách",
            "CAN CUOC CONG DAN 096300000001",
            "SỐ ĐỊNH DANH CÁ NHÂN: 079099000001",
        ] {
            assert_eq!(hits(text), one("citizen-id", 1), "{text}");
            assert_eq!(detect(text).level, Level::Confidential);
        }
        clean("Mã đơn hàng 001200000001");
        clean("CCCD: 097200000001"); // No such province.
        clean("CCCD: 000200000001");
        clean("CCCD: 001900000001"); // No such century.
        clean("CCCD: 0012000000012");
        // Keyword exactly at the edge of the context, then just past it. The
        // letters are several bytes long: distance is counted in characters.
        let far = |n: usize| format!("cccd{}001200000001", "ố".repeat(n));
        assert_eq!(hits(&far(76)), one("citizen-id", 1));
        clean(&far(77));
    }

    #[test]
    fn citizen_id_list_needs_the_keyword_only_once() {
        let list = |n: u32| {
            let rows: String = (0..n)
                .map(|i| format!("Nguyễn Văn A\t0012{i:08}\n"))
                .collect();
            format!("Họ tên\tSố CCCD\n{rows}")
        };
        assert_eq!(hits(&list(19)), one("citizen-id", 19));
        assert_eq!(detect(&list(19)).level, Level::Confidential);
        assert_eq!(detect(&list(20)).level, Level::Secret);
    }

    fn rule(regex: &str, min_count: u32) -> Rule {
        Rule {
            name: "employee-id".into(),
            regex: regex.into(),
            min_count: NonZeroU32::new(min_count).unwrap(),
            level: Level::Internal,
        }
    }

    #[test]
    fn custom_rules_need_min_count_matches() {
        let scanner = Scanner::new(&[rule(r"NV\d{6}", 2)]).unwrap();
        assert_eq!(scanner.detect("NV123456").level, Level::Public);
        let report = scanner.detect("NV123456 NV123457");
        assert_eq!(report.level, Level::Internal);
        assert_eq!(report.hits[0].count, 2);
    }

    #[test]
    fn highest_level_wins() {
        let scanner = Scanner::new(&[rule("x", 1)]).unwrap();
        let report = scanner.detect(&format!("x {}", card(1)));
        assert_eq!(report.level, Level::Confidential);
        assert_eq!(report.hits.len(), 2);
        assert_eq!(scanner.detect("").level, Level::Public);
    }

    #[test]
    fn rules_id_changes_with_the_rules() {
        let ids = [
            rules_id(&[]),
            rules_id(&[rule("a", 1)]),
            rules_id(&[rule("b", 1)]),
            rules_id(&[rule("a", 2)]),
            rules_id(&[rule("a", 1), rule("a", 1)]),
        ];
        assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len());
        assert_eq!(rules_id(&[rule("a", 1)]), ids[1]);
    }
}

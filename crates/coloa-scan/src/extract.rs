//! Turns a file into plain text.

use std::fs::File;
use std::io::{BufRead, BufReader, Cursor, Read};

use anyhow::{Context, Result, bail, ensure};
use quick_xml::events::Event;
use quick_xml::{Reader, escape};
use unicode_normalization::{UnicodeNormalization, is_nfc};
use zip::ZipArchive;

const MIB: u64 = 1024 * 1024;
pub const MAX_FILE: u64 = 64 * MIB;
pub const MAX_UNPACKED: u64 = 256 * MIB;

/// How much of the start of a file is used to tell its type.
const HEAD: u64 = 8192;

/// Returns `None` if the file type is not supported.
pub fn text(file: &File) -> Result<Option<String>> {
    let mut data = Vec::new();
    file.take(HEAD).read_to_end(&mut data)?;
    let zip = data.starts_with(b"PK\x03\x04");
    if !zip && !is_text(&data) {
        return Ok(None);
    }

    file.take(MAX_FILE + 1 - data.len() as u64)
        .read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= MAX_FILE,
        "larger than {} MiB",
        MAX_FILE / MIB
    );
    let text = if zip {
        match office_text(&data)? {
            Some(text) => text,
            None => return Ok(None),
        }
    } else {
        decode(data)
    };
    // The same Vietnamese letter can be stored as one or several characters.
    Ok(Some(if is_nfc(&text) {
        text
    } else {
        text.nfc().collect()
    }))
}

fn has_utf16_mark(data: &[u8]) -> bool {
    data.starts_with(&[0xff, 0xfe]) || data.starts_with(&[0xfe, 0xff])
}

fn is_text(head: &[u8]) -> bool {
    if has_utf16_mark(head) {
        return true;
    }
    if head.starts_with(b"%PDF-") || head.contains(&0) {
        return false;
    }
    // Compressed or encrypted data is about 10% control characters.
    let control = head
        .iter()
        .filter(|&&byte| byte < 0x20 && !b"\t\n\r\x0c\x1b".contains(&byte))
        .count();
    control * 50 <= head.len()
}

fn decode(data: Vec<u8>) -> String {
    if has_utf16_mark(&data) {
        let from_bytes = if data[0] == 0xff {
            u16::from_le_bytes
        } else {
            u16::from_be_bytes
        };
        let units = data[2..].chunks_exact(2).map(|c| from_bytes([c[0], c[1]]));
        return char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
    }
    // Other encodings lose their accented letters, but digits, keys and tokens
    // are ASCII in all common ones.
    String::from_utf8(data).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Text of a docx, xlsx or pptx file, or `None` for any other zip file.
fn office_text(data: &[u8]) -> Result<Option<String>> {
    let mut archive = ZipArchive::new(Cursor::new(data)).context("damaged zip file")?;
    if archive.index_for_name("[Content_Types].xml").is_none() {
        return Ok(None);
    }
    let mut text = String::new();
    let mut unpacked = 0;
    for index in 0..archive.len() {
        let part = archive.by_index(index).context("damaged office file")?;
        if !part
            .name()
            .context("damaged office file")?
            .ends_with(".xml")
        {
            continue;
        }
        // One byte over the limit, so that reaching it can be noticed.
        let mut part = part.take(MAX_UNPACKED + 1 - unpacked);
        let result = xml_text(BufReader::new(&mut part), &mut text);
        unpacked = MAX_UNPACKED + 1 - part.limit();
        // Checked first: cutting a part short also makes its XML invalid.
        ensure!(
            unpacked <= MAX_UNPACKED,
            "larger than {} MiB when unpacked",
            MAX_UNPACKED / MIB
        );
        result.context("damaged office file")?;
        text.push('\n');
    }
    Ok(Some(text))
}

/// Appends the text content of an XML part.
///
/// Word splits a sentence into many elements, so text is joined without a
/// separator unless the element that ends is a paragraph, a cell and so on.
fn xml_text(input: impl BufRead, text: &mut String) -> Result<()> {
    let mut reader = Reader::from_reader(input);
    let mut buffer = Vec::new();
    loop {
        match reader.read_event_into(&mut buffer)? {
            Event::Text(part) => text.push_str(&part),
            Event::CData(part) => text.push_str(&part),
            Event::GeneralRef(name) => {
                if let Some(c) = name.resolve_char_ref()? {
                    text.push(c);
                } else if let Some(s) = escape::resolve_predefined_entity(&name) {
                    text.push_str(s);
                } else {
                    bail!("unknown XML entity");
                }
            }
            Event::End(tag) => match tag.local_name().as_ref() {
                // Runs of text, and the formatting around them.
                "t" | "r" | "rPr" => {}
                _ => separate(text),
            },
            Event::Empty(tag) if matches!(tag.local_name().as_ref(), "br" | "tab" | "cr") => {
                separate(text);
            }
            Event::Eof => return Ok(()),
            _ => {}
        }
        buffer.clear();
    }
}

fn separate(text: &mut String) {
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{Seek, Write};
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    pub fn file_with(data: &[u8]) -> File {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(data).unwrap();
        file.rewind().unwrap();
        file
    }

    pub fn zip_with(parts: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in parts {
            zip.start_file(*name, SimpleFileOptions::default()).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn office(part: &str, xml: &str) -> Vec<u8> {
        zip_with(&[("[Content_Types].xml", b"<Types/>"), (part, xml.as_bytes())])
    }

    fn text_of(data: &[u8]) -> Result<Option<String>> {
        text(&file_with(data))
    }

    #[test]
    fn plain_text_is_kept() {
        assert_eq!(text_of(b"").unwrap().unwrap(), "");
        assert_eq!(
            text_of("Căn cước\n".as_bytes()).unwrap().unwrap(),
            "Căn cước\n"
        );
    }

    #[test]
    fn utf16_and_legacy_encodings_are_read() {
        let le: Vec<u8> = "\u{feff}Số 1"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let be: Vec<u8> = "\u{feff}Số 1"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        assert_eq!(text_of(&le).unwrap().unwrap(), "Số 1");
        assert_eq!(text_of(&be).unwrap().unwrap(), "Số 1");
        let latin1 = text_of(b"caf\xe9 0123").unwrap().unwrap();
        assert!(latin1.ends_with(" 0123"));
    }

    #[test]
    fn decomposed_letters_are_joined() {
        assert_eq!(
            text_of("ca\u{306}n".as_bytes()).unwrap().unwrap(),
            "c\u{103}n"
        );
    }

    #[test]
    fn binary_files_are_unsupported() {
        assert_eq!(text_of(b"\x7fELF\x02\x01\x01\0\0").unwrap(), None);
        assert_eq!(text_of(b"%PDF-1.7\ntext").unwrap(), None);
        let noise: Vec<u8> = (0..4000u32).map(|i| (i * 7 % 255 + 1) as u8).collect();
        assert_eq!(text_of(&noise).unwrap(), None);
        assert_eq!(text_of(&zip_with(&[("a.txt", b"hi")])).unwrap(), None);
    }

    #[test]
    fn word_runs_are_joined_and_paragraphs_are_not() {
        let xml = r#"<w:document><w:body>
            <w:p><w:r><w:rPr><w:b/></w:rPr><w:t>0012</w:t></w:r><w:r><w:t>34 &amp; &#x41;</w:t></w:r></w:p><w:p><w:r><w:t>next</w:t><w:br/><w:t>line</w:t></w:r></w:p>
        </w:body></w:document>"#;
        let text = text_of(&office("word/document.xml", xml)).unwrap().unwrap();
        let lines: Vec<_> = text.split_whitespace().collect();
        assert_eq!(lines, ["001234", "&", "A", "next", "line"]);
    }

    #[test]
    fn spreadsheet_cells_are_separated() {
        let xml = "<sst><si><t>123</t></si><si><t>456</t></si></sst>";
        let text = text_of(&office("xl/sharedStrings.xml", xml))
            .unwrap()
            .unwrap();
        assert_eq!(text.split_whitespace().collect::<Vec<_>>(), ["123", "456"]);
        let xml = "<sheetData><row><c><v>12</v></c><c><v>34</v></c></row></sheetData>";
        let text = text_of(&office("xl/worksheets/sheet1.xml", xml))
            .unwrap()
            .unwrap();
        assert_eq!(text.split_whitespace().collect::<Vec<_>>(), ["12", "34"]);
    }

    #[test]
    fn damaged_files_are_errors() {
        assert!(text_of(b"PK\x03\x04 not a zip").is_err());
        assert!(text_of(&office("word/document.xml", "<a><b></a>")).is_err());
        let mut cut = office("word/document.xml", &"<a>x</a>".repeat(100));
        cut.truncate(cut.len() / 2);
        assert!(text_of(&cut).is_err());
    }

    #[test]
    fn size_limits_are_enforced() {
        let error = text_of(&vec![b'a'; MAX_FILE as usize + 1]).unwrap_err();
        assert!(error.to_string().contains("larger than 64 MiB"), "{error}");

        // A zip bomb: small on disk, over the limit only as a sum of its parts.
        let part = [b"<a>", vec![b' '; 90 * MIB as usize].as_slice(), b"</a>"].concat();
        let bomb = zip_with(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("1.xml", &part),
            ("2.xml", &part),
            ("3.xml", &part),
        ]);
        assert!((bomb.len() as u64) < MIB);
        let error = text_of(&bomb).unwrap_err();
        assert!(error.to_string().contains("when unpacked"), "{error:#}");
    }
}

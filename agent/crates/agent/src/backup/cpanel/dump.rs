use std::io::{self, BufRead, Read, Write};

use super::archive::invalid;

const MAX_STATEMENT: usize = 16 * 1024 * 1024;
const UNSUPPORTED: &str =
    "the dump contains SQL outside the supported InnoDB table and literal row format";
const FOREIGN_KEYS: &str = "the dump contains foreign keys";
const ENGINE: &str = "the dump contains tables that do not use InnoDB";

/// Validate the entire dump before the staging client can see it. The output
/// contains only recognized SQL and uses the client's fixed UTF-8 SQL mode.
/// Dump directives and comments are consumed here, including versioned ones.
pub(super) fn sanitize(mut input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let mut line = Vec::new();
    let mut statement = Vec::new();
    output.write_all(b"-- Validated cPanel dump\n")?;
    loop {
        line.clear();
        if input
            .by_ref()
            .take(MAX_STATEMENT as u64 + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            break;
        }
        if line.len() > MAX_STATEMENT || line.contains(&0) || std::str::from_utf8(&line).is_err() {
            return Err(invalid(
                "the dump contains an oversized line, NUL byte, or non-UTF-8 data",
            ));
        }
        let body = line.trim_ascii();
        if statement.is_empty() {
            if matches!(
                body,
                b"/*!999999\\- enable the sandbox mode */"
                    | b"/*M!999999\\- enable the sandbox mode */"
            ) {
                continue;
            }
            if let Some(body) = body
                .strip_prefix(b"/*!")
                .or_else(|| body.strip_prefix(b"/*M!"))
            {
                let (version, body) =
                    body.split_at(body.iter().take_while(|c| c.is_ascii_digit()).count());
                let body = body
                    .strip_suffix(b"*/;")
                    .ok_or_else(|| invalid(UNSUPPORTED))?;
                if !matches!(version.len(), 5 | 6) || !directive(Tokens(body)) {
                    return Err(invalid(UNSUPPORTED));
                }
                continue;
            }
        }
        let mut tokens = Tokens(body);
        let mut remaining = body.len();
        let mut starts_line = true;
        while let Some(token) = tokens.next()? {
            if token == b";" {
                if !directive(Tokens(&statement)) {
                    validate(Tokens(&statement)).map_err(invalid)?;
                    output.write_all(&statement)?;
                    output.write_all(b";\n")?;
                }
                statement.clear();
            } else {
                // Preserve adjacency within a line and separate tokens across
                // whitespace, comments and line boundaries.
                let space = !statement.is_empty()
                    && (starts_line || remaining > tokens.0.len() + token.len());
                if statement.len() + token.len() + usize::from(space) > MAX_STATEMENT {
                    return Err(invalid("the dump contains an oversized SQL statement"));
                }
                if space {
                    statement.push(b' ');
                }
                statement.extend_from_slice(token);
            }
            starts_line = false;
            remaining = tokens.0.len();
        }
    }
    if !statement.is_empty() {
        return Err(invalid("the dump contains an unterminated SQL statement"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Tokens<'a>(&'a [u8]);

impl<'a> Tokens<'a> {
    fn next(&mut self) -> io::Result<Option<&'a [u8]>> {
        loop {
            self.0 = self.0.trim_ascii_start();
            let Some((&first, rest)) = self.0.split_first() else {
                return Ok(None);
            };
            if first == b'#'
                || (first == b'-'
                    && rest.starts_with(b"-")
                    && rest.get(1).is_none_or(u8::is_ascii_whitespace))
            {
                self.0 = &[];
                return Ok(None);
            }
            if self.0.starts_with(b"/*") {
                // Inline executable comments and optimizer hints are SQL.
                if matches!(rest.get(1), Some(b'!' | b'M' | b'm' | b'+')) {
                    return Err(invalid(UNSUPPORTED));
                }
                let end = self.0[2..]
                    .windows(2)
                    .position(|pair| pair == b"*/")
                    .ok_or_else(|| invalid(UNSUPPORTED))?;
                self.0 = &self.0[end + 4..];
                continue;
            }
            let len = match first {
                b'\'' | b'`' => quoted(first, rest).ok_or_else(|| invalid(UNSUPPORTED))?,
                b'(' | b')' | b',' | b'=' | b';' => 1,
                _ if atom_byte(first) => 1 + rest.iter().take_while(|&&c| atom_byte(c)).count(),
                _ => return Err(invalid(UNSUPPORTED)),
            };
            let (token, rest) = self.0.split_at(len);
            if token.iter().any(u8::is_ascii_control) {
                return Err(invalid(UNSUPPORTED));
            }
            self.0 = rest;
            return Ok(Some(token));
        }
    }

    fn take(&mut self, word: &[u8]) -> bool {
        self.accept(|token| token.eq_ignore_ascii_case(word))
    }

    fn accept(&mut self, test: impl FnOnce(&[u8]) -> bool) -> bool {
        let mut copy = *self;
        if copy.next().ok().flatten().is_some_and(test) {
            *self = copy;
            true
        } else {
            false
        }
    }

    fn end(self) -> bool {
        self.0.trim_ascii().is_empty()
    }

    fn list(&mut self, element: impl Fn(&mut Self) -> bool) -> bool {
        if !self.take(b"(") || !element(self) {
            return false;
        }
        while self.take(b",") {
            if !element(self) {
                return false;
            }
        }
        self.take(b")")
    }
}

fn atom_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$' | b'@' | b'.' | b'-' | b'+')
}

fn quoted(delimiter: u8, mut rest: &[u8]) -> Option<usize> {
    let len = rest.len();
    while let Some((&c, tail)) = rest.split_first() {
        rest = tail;
        if c == delimiter {
            if rest.first() == Some(&delimiter) {
                rest = &rest[1..];
            } else {
                return Some(1 + len - rest.len());
            }
        } else if c == b'\\' {
            if delimiter == b'`' || !rest.first().is_some_and(|c| b"\\'\"0bnrtZ%_".contains(c)) {
                return None;
            }
            rest = &rest[1..];
        }
    }
    None
}

fn identifier(token: &[u8]) -> bool {
    token.first() == Some(&b'`') && token.len() > 2
        || token
            .first()
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
            && token
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$'))
}

fn string(token: &[u8]) -> bool {
    token.first() == Some(&b'\'')
}

fn unsigned(token: &[u8]) -> bool {
    token.iter().all(u8::is_ascii_digit)
}

fn number(token: &[u8]) -> bool {
    if let Some(hex) = token.strip_prefix(b"0x") {
        return !hex.is_empty() && hex.iter().all(u8::is_ascii_hexdigit);
    }
    // The input token consists of ASCII bytes. Parse the SQL decimal grammar
    // without converting or rounding the archived value.
    let token = token
        .strip_prefix(b"-")
        .or_else(|| token.strip_prefix(b"+"))
        .unwrap_or(token);
    let find = |c| token.iter().position(|byte| *byte == c);
    let exponent = find(b'e').or_else(|| find(b'E'));
    let decimal = if let Some(index) = exponent {
        let exp = &token[index + 1..];
        let exp = exp
            .strip_prefix(b"-")
            .or_else(|| exp.strip_prefix(b"+"))
            .unwrap_or(exp);
        if exp.is_empty() || !unsigned(exp) {
            return false;
        }
        &token[..index]
    } else {
        token
    };
    let digits = decimal.iter().filter(|c| c.is_ascii_digit()).count();
    let points = decimal.iter().filter(|&&c| c == b'.').count();
    digits > 0 && points <= 1 && digits + points == decimal.len()
}

fn value(tokens: &mut Tokens<'_>) -> bool {
    tokens.take(b"NULL")
        || tokens.accept(|token| string(token) || number(token))
        || (tokens.take(b"_binary") && tokens.accept(string))
}

// These declarations are redundant for an empty, private staging schema.
// Only the known dump forms below are discarded. Every other directive fails.
fn directive(mut tokens: Tokens<'_>) -> bool {
    if tokens.take(b"DROP") {
        return tokens.take(b"TABLE")
            && tokens.take(b"IF")
            && tokens.take(b"EXISTS")
            && tokens.accept(identifier)
            && tokens.end();
    }
    if tokens.take(b"LOCK") {
        return tokens.take(b"TABLES")
            && tokens.accept(identifier)
            && tokens.take(b"WRITE")
            && tokens.end();
    }
    if tokens.take(b"UNLOCK") {
        return tokens.take(b"TABLES") && tokens.end();
    }
    if tokens.take(b"ALTER") {
        return tokens.take(b"TABLE")
            && tokens.accept(identifier)
            && (tokens.take(b"DISABLE") || tokens.take(b"ENABLE"))
            && tokens.take(b"KEYS")
            && tokens.end();
    }

    // Standard dump headers and footers. Re-tokenize their assignment syntax
    // so both raw and executable-comment forms follow the same allowlist.
    if !tokens.take(b"SET") {
        return false;
    }
    if tokens.take(b"NAMES") {
        return tokens.accept(utf8) && tokens.end();
    }
    let saved = [
        (
            &b"CHARACTER_SET_CLIENT"[..],
            &b"@@CHARACTER_SET_CLIENT"[..],
            &b"@OLD_CHARACTER_SET_CLIENT"[..],
        ),
        (
            b"CHARACTER_SET_RESULTS",
            b"@@CHARACTER_SET_RESULTS",
            b"@OLD_CHARACTER_SET_RESULTS",
        ),
        (
            b"COLLATION_CONNECTION",
            b"@@COLLATION_CONNECTION",
            b"@OLD_COLLATION_CONNECTION",
        ),
        (b"TIME_ZONE", b"@@TIME_ZONE", b"@OLD_TIME_ZONE"),
        (b"UNIQUE_CHECKS", b"@@UNIQUE_CHECKS", b"@OLD_UNIQUE_CHECKS"),
        (
            b"FOREIGN_KEY_CHECKS",
            b"@@FOREIGN_KEY_CHECKS",
            b"@OLD_FOREIGN_KEY_CHECKS",
        ),
        (b"SQL_MODE", b"@@SQL_MODE", b"@OLD_SQL_MODE"),
        (b"SQL_NOTES", b"@@SQL_NOTES", b"@OLD_SQL_NOTES"),
        (
            b"CHARACTER_SET_CLIENT",
            b"@@CHARACTER_SET_CLIENT",
            b"@SAVED_CS_CLIENT",
        ),
    ];
    if saved.iter().any(|(name, system, variable)| {
        let mut t = tokens;
        if t.take(name) {
            return t.take(b"=") && t.take(variable) && t.end();
        }
        if !t.take(variable) || !t.take(b"=") || !t.take(system) {
            return false;
        }
        if t.end() {
            return true;
        }
        t.take(b",")
            && t.take(name)
            && t.take(b"=")
            && t.accept(|value| match *name {
                b"TIME_ZONE" => value == b"'+00:00'",
                b"SQL_MODE" => value.eq_ignore_ascii_case(b"'NO_AUTO_VALUE_ON_ZERO'"),
                b"UNIQUE_CHECKS" | b"FOREIGN_KEY_CHECKS" | b"SQL_NOTES" => value == b"0",
                _ => false,
            })
            && t.end()
    }) {
        return true;
    }
    // Some dump clients emit this assignment separately inside table DDL.
    tokens.take(b"CHARACTER_SET_CLIENT") && tokens.take(b"=") && tokens.accept(utf8) && tokens.end()
}

fn utf8(token: &[u8]) -> bool {
    [b"utf8".as_slice(), b"utf8mb3", b"utf8mb4"]
        .iter()
        .any(|value| token.eq_ignore_ascii_case(value))
}

fn validate(mut tokens: Tokens<'_>) -> Result<(), &'static str> {
    if tokens.take(b"INSERT") {
        if tokens.take(b"INTO")
            && tokens.accept(identifier)
            && (tokens.take(b"VALUES")
                || (tokens.list(|t| t.accept(identifier)) && tokens.take(b"VALUES")))
        {
            while tokens.list(value) {
                if tokens.end() {
                    return Ok(());
                }
                if !tokens.take(b",") {
                    break;
                }
            }
        }
        return Err(UNSUPPORTED);
    }
    if !tokens.take(b"CREATE")
        || !tokens.take(b"TABLE")
        || !tokens.accept(identifier)
        || !tokens.take(b"(")
    {
        return Err(UNSUPPORTED);
    }
    loop {
        if tokens.take(b"CONSTRAINT") || tokens.take(b"FOREIGN") {
            return Err(FOREIGN_KEYS);
        }
        if !definition(&mut tokens) {
            return Err(UNSUPPORTED);
        }
        if tokens.take(b")") {
            break;
        }
        if !tokens.take(b",") {
            return Err(UNSUPPORTED);
        }
    }
    if !tokens.take(b"ENGINE") || !tokens.take(b"=") || !tokens.take(b"INNODB") {
        return Err(ENGINE);
    }
    while !tokens.end() {
        tokens.take(b"DEFAULT");
        if tokens.take(b"AUTO_INCREMENT") {
            if !tokens.take(b"=") || !tokens.accept(unsigned) {
                return Err(UNSUPPORTED);
            }
        } else if tokens.take(b"CHARSET")
            || tokens.take(b"COLLATE")
            || (tokens.take(b"CHARACTER") && tokens.take(b"SET"))
        {
            if !tokens.take(b"=") || !tokens.accept(identifier) {
                return Err(UNSUPPORTED);
            }
        } else if tokens.take(b"COMMENT") {
            if !tokens.take(b"=") || !tokens.accept(string) {
                return Err(UNSUPPORTED);
            }
        } else if tokens.take(b"ROW_FORMAT") {
            if !tokens.take(b"=")
                || !(tokens.take(b"DYNAMIC")
                    || tokens.take(b"COMPACT")
                    || tokens.take(b"REDUNDANT"))
            {
                return Err(UNSUPPORTED);
            }
        } else {
            return Err(UNSUPPORTED);
        }
    }
    Ok(())
}

fn definition(tokens: &mut Tokens<'_>) -> bool {
    if tokens.take(b"PRIMARY") {
        return tokens.take(b"KEY") && tokens.list(index_column);
    }
    if tokens.take(b"UNIQUE") {
        return (tokens.take(b"KEY") || tokens.take(b"INDEX"))
            && tokens.accept(identifier)
            && tokens.list(index_column);
    }
    if tokens.take(b"KEY") || tokens.take(b"INDEX") {
        return tokens.accept(identifier) && tokens.list(index_column);
    }
    if !tokens.accept(identifier) || !column_type(tokens) {
        return false;
    }
    tokens.take(b"UNSIGNED");
    tokens.take(b"ZEROFILL");
    if tokens.take(b"CHARACTER") && (!tokens.take(b"SET") || !tokens.accept(identifier)) {
        return false;
    }
    if tokens.take(b"COLLATE") && !tokens.accept(identifier) {
        return false;
    }
    if tokens.take(b"NOT") {
        if !tokens.take(b"NULL") {
            return false;
        }
    } else {
        tokens.take(b"NULL");
    }
    if tokens.take(b"DEFAULT") && !value(tokens) && !timestamp(tokens) {
        return false;
    }
    if tokens.take(b"ON") && (!tokens.take(b"UPDATE") || !timestamp(tokens)) {
        return false;
    }
    tokens.take(b"AUTO_INCREMENT");
    !tokens.take(b"COMMENT") || tokens.accept(string)
}

fn timestamp(tokens: &mut Tokens<'_>) -> bool {
    tokens.take(b"CURRENT_TIMESTAMP")
        && (!tokens.take(b"(")
            || (tokens.take(b")") || (tokens.accept(unsigned) && tokens.take(b")"))))
}

fn index_column(tokens: &mut Tokens<'_>) -> bool {
    if !tokens.accept(identifier)
        || (tokens.take(b"(") && (!tokens.accept(unsigned) || !tokens.take(b")")))
    {
        return false;
    }
    if !tokens.take(b"ASC") {
        tokens.take(b"DESC");
    }
    true
}

fn column_type(tokens: &mut Tokens<'_>) -> bool {
    if tokens.take(b"ENUM") || tokens.take(b"SET") {
        return tokens.list(|tokens| tokens.accept(string));
    }
    tokens.accept(|token| {
        [
            "BIT",
            "BOOL",
            "BOOLEAN",
            "TINYINT",
            "SMALLINT",
            "MEDIUMINT",
            "INT",
            "INTEGER",
            "BIGINT",
            "DECIMAL",
            "NUMERIC",
            "FLOAT",
            "DOUBLE",
            "REAL",
            "DATE",
            "DATETIME",
            "TIME",
            "TIMESTAMP",
            "YEAR",
            "CHAR",
            "VARCHAR",
            "BINARY",
            "VARBINARY",
            "TINYTEXT",
            "TEXT",
            "MEDIUMTEXT",
            "LONGTEXT",
            "TINYBLOB",
            "BLOB",
            "MEDIUMBLOB",
            "LONGBLOB",
            "JSON",
        ]
        .iter()
        .any(|name| token.eq_ignore_ascii_case(name.as_bytes()))
    }) && (!tokens.take(b"(")
        || (tokens.accept(unsigned)
            && (!tokens.take(b",") || tokens.accept(unsigned))
            && tokens.take(b")")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwards_table_and_row_data_with_dump_boilerplate_removed() {
        let dump = br#"/*M!999999\- enable the sandbox mode */
-- Standard dump preamble
/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET NAMES utf8mb4 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
DROP TABLE IF EXISTS `notes`;
/*!40101 SET @saved_cs_client = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `notes` (
  `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `note` varchar(255) DEFAULT NULL,
  `changed_at` timestamp DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `note_prefix` (`note`(30))
) ENGINE=InnoDB AUTO_INCREMENT=4 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
LOCK TABLES `notes` WRITE;
/*!40000 ALTER TABLE `notes` DISABLE KEYS */;
INSERT INTO `notes` (`id`, `note`) VALUES (1,'it\'s text; /* note */'),(2,'two ''quotes'''),(3,0x4142);
/*!40000 ALTER TABLE `notes` ENABLE KEYS */;
UNLOCK TABLES;
/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
"#;
        let mut output = Vec::new();
        sanitize(&dump[..], &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.lines().count(), 3);
        assert!(
            output
                .lines()
                .nth(1)
                .unwrap()
                .starts_with("CREATE TABLE `notes`")
        );
        assert!(output.contains(r"'it\'s text; /* note */'"));
        assert!(output.contains("'two ''quotes'''") && output.contains("0x4142"));
        assert!(!output.contains("/*!"));
    }

    #[test]
    fn rejects_sql_outside_bounded_table_creation_and_literal_inserts() {
        for sql in [
            "SET SESSION default_storage_engine = MEMORY;",
            "/*!40101 SET SESSION default_storage_engine = MEMORY */;",
            "/*M!100100 SET SESSION default_tmp_storage_engine = MEMORY */;",
            "SET NAMES latin1;",
            "CREATE TABLE settings (id INT);",
            "CREATE TABLE settings (id INT) ENGINE=MEMORY;",
            "CREATE TEMPORARY TABLE settings (id INT) ENGINE=InnoDB;",
            "CREATE TABLE settings (id INT) ENGINE=InnoDB /*!50100 ROW_FORMAT=COMPRESSED */;",
            "CREATE TABLE settings (id INT) ENGINE=InnoDB ROW_FORMAT=COMPRESSED;",
            "CREATE TABLE settings (id INT) ENGINE=InnoDB SELECT 1;",
            "INSERT INTO settings SELECT 1;",
            "INSERT INTO settings VALUES (ABS(1));",
            "INSERT INTO settings VALUES (1) ON DUPLICATE KEY UPDATE id = 2;",
            "INSERT INTO settings VALUES (1)",
        ] {
            let mut output = Vec::new();
            let err = sanitize(sql.as_bytes(), &mut output).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{sql}");
            assert_eq!(output, b"-- Validated cPanel dump\n", "{sql}");
        }
    }
}

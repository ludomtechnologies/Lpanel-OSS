use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
};

use ring::hmac;
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

use super::State;

const UNIQUE_BUCKETS: usize = 1024;
const DIMENSION_LIMIT: usize = 256;
const SESSION_LIMIT: usize = 16_384;
const SESSION_SECONDS: i64 = 30 * 60;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record<'a> {
    pub ip: IpAddr,
    at: &'a str,
    method: &'a str,
    #[serde(borrow)]
    uri: std::borrow::Cow<'a, str>,
    status: &'a str,
    bytes: &'a str,
    #[serde(borrow)]
    referer: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    agent: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    content_type: std::borrow::Cow<'a, str>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Counts {
    hits: u64,
    pages: u64,
    visits: u64,
    bytes: u64,
}

impl Counts {
    fn add(&mut self, other: &Self) {
        self.hits = self.hits.saturating_add(other.hits);
        self.pages = self.pages.saturating_add(other.pages);
        self.visits = self.visits.saturating_add(other.visits);
        self.bytes = self.bytes.saturating_add(other.bytes);
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(transparent)]
struct Ranking(BTreeMap<String, u64>);

impl Ranking {
    fn count(&mut self, label: &str) {
        if let Some(count) = self.0.get_mut(label) {
            *count = count.saturating_add(1);
        } else if self.0.len() < DIMENSION_LIMIT {
            self.0.insert(label.to_owned(), 1);
        } else {
            // Misra–Gries bounds memory for attacker-controlled dimensions.
            self.0.retain(|_, count| {
                *count -= 1;
                *count != 0
            });
        }
    }

    fn top(&self) -> Vec<Rank<'_>> {
        let mut rows = self
            .0
            .iter()
            .map(|(label, &count)| Rank { label, count })
            .collect::<Vec<_>>();
        rows.sort_unstable_by(|a, b| b.count.cmp(&a.count).then_with(|| a.label.cmp(b.label)));
        rows.truncate(20);
        rows
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Month {
    days: BTreeMap<u8, Counts>,
    unique: Vec<u8>,
    sessions: HashMap<u64, i64>,
    session_cleanup_at: i64,
    visits_approximate: bool,
    pages: Ranking,
    referrers: Ranking,
    user_agents: Ranking,
    countries: Ranking,
    geoip: bool,
    statuses: BTreeMap<u16, u64>,
}

impl Default for Month {
    fn default() -> Self {
        Self {
            days: BTreeMap::new(),
            unique: vec![0; UNIQUE_BUCKETS],
            sessions: HashMap::new(),
            session_cleanup_at: 0,
            visits_approximate: false,
            pages: Ranking::default(),
            referrers: Ranking::default(),
            user_agents: Ranking::default(),
            countries: Ranking::default(),
            geoip: false,
            statuses: BTreeMap::new(),
        }
    }
}

impl Month {
    fn visit(&mut self, visitor: u64, timestamp: i64) -> bool {
        let bucket = (visitor as usize) & (UNIQUE_BUCKETS - 1);
        let rank = (visitor | (UNIQUE_BUCKETS as u64 - 1)).leading_zeros() as u8 + 1;
        self.unique[bucket] = self.unique[bucket].max(rank);
        if timestamp >= self.session_cleanup_at {
            self.sessions
                .retain(|_, last| timestamp - *last < SESSION_SECONDS);
            self.session_cleanup_at = timestamp + 60;
        }
        if let Some(last) = self.sessions.get_mut(&visitor) {
            let new = timestamp - *last >= SESSION_SECONDS;
            *last = (*last).max(timestamp);
            return new;
        }
        if self.sessions.len() < SESSION_LIMIT {
            self.sessions.insert(visitor, timestamp);
        } else {
            self.visits_approximate = true;
        }
        true
    }

    fn unique_visitors(&self, visits: u64) -> u64 {
        let size = UNIQUE_BUCKETS as f64;
        let inverse_sum = self
            .unique
            .iter()
            .map(|&rank| 2f64.powi(-i32::from(rank)))
            .sum::<f64>();
        let estimate = (0.7213 / (1.0 + 1.079 / size)) * size * size / inverse_sum;
        let empty = self.unique.iter().filter(|&&rank| rank == 0).count();
        let count = if empty > 0 && estimate < 2.5 * size {
            size * (size / empty as f64).ln()
        } else {
            estimate
        };
        (count.round() as u64).min(visits)
    }

    pub(super) fn discard_sessions(&mut self) {
        self.sessions.clear();
    }

    pub(super) fn valid(&self) -> bool {
        self.unique.len() == UNIQUE_BUCKETS
    }
}

impl Record<'_> {
    pub(super) fn add(
        &self,
        months: &mut BTreeMap<String, Month>,
        key: &hmac::Key,
        earliest: &str,
        now: OffsetDateTime,
        country: impl FnOnce(IpAddr) -> Option<String>,
        geoip: bool,
    ) {
        let (Ok(at), Ok(status), Ok(bytes)) = (
            OffsetDateTime::parse(self.at, &Rfc3339),
            self.status.parse::<u16>(),
            self.bytes.parse::<u64>(),
        ) else {
            return;
        };
        if !(100..=599).contains(&status) || at > now {
            return;
        }
        let at = at.to_offset(UtcOffset::UTC);
        let month = month_key(at);
        if month.as_str() < earliest {
            return;
        }
        let month_stats = months.entry(month.clone()).or_default();
        let ip = self.ip.to_canonical();
        let mut visitor = hmac::Context::with_key(key);
        visitor.update(month.as_bytes());
        visitor.update(&[if ip.is_ipv4() { 4 } else { 6 }]);
        match ip {
            IpAddr::V4(addr) => visitor.update(&addr.octets()),
            IpAddr::V6(addr) => visitor.update(&addr.octets()),
        }
        let agent = label(&self.agent, 256);
        visitor.update(agent.as_bytes());
        let digest = visitor.sign();
        let mut id = [0; 8];
        id.copy_from_slice(&digest.as_ref()[..8]);
        let visit = month_stats.visit(u64::from_be_bytes(id), at.unix_timestamp());
        let path = self.uri.split(['?', '#']).next().unwrap_or_default();
        let page = matches!(self.method, "GET" | "POST")
            && ((200..300).contains(&status) || status == 304)
            && path.starts_with('/')
            && !path.starts_with("/.well-known/acme-challenge/")
            && (matches!(
                self.content_type.split(';').next(),
                Some("text/html" | "application/xhtml+xml"),
            ) || (status == 304
                && matches!(self.content_type.as_ref(), "" | "-")
                && likely_page(path)));
        let counts = month_stats.days.entry(at.day()).or_default();
        counts.add(&Counts {
            hits: 1,
            pages: u64::from(page),
            visits: u64::from(visit),
            bytes,
        });
        if page {
            month_stats.pages.count(&label(path, 256));
        }
        if let Some(origin) = referrer_origin(&self.referer) {
            month_stats.referrers.count(&origin);
        }
        if !agent.is_empty() && agent != "-" {
            month_stats.user_agents.count(&agent);
        }
        month_stats.geoip |= geoip;
        if let Some(code) = country(ip)
            .filter(|code| code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_uppercase()))
        {
            month_stats.countries.count(&code);
        }
        let status_count = month_stats.statuses.entry(status).or_default();
        *status_count = status_count.saturating_add(1);
    }
}

fn likely_page(path: &str) -> bool {
    let last = path.rsplit('/').next().unwrap_or_default();
    last.rsplit_once('.')
        .is_none_or(|(_, ext)| matches!(ext, "html" | "htm" | "php" | "xhtml"))
}

fn referrer_origin(raw: &str) -> Option<String> {
    let url = url::Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let origin = url.origin().ascii_serialization();
    (origin.len() <= 256).then_some(origin)
}

fn label(raw: &str, limit: usize) -> String {
    let end = raw.floor_char_boundary(limit.min(raw.len()));
    raw[..end]
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect()
}

pub(super) fn month_key(at: OffsetDateTime) -> String {
    format!("{:04}-{:02}", at.year(), u8::from(at.month()))
}

pub(super) fn months_before(at: OffsetDateTime, months: i32) -> String {
    let index = at.year() * 12 + i32::from(u8::from(at.month())) - 1 - months;
    format!(
        "{:04}-{:02}",
        index.div_euclid(12),
        index.rem_euclid(12) + 1
    )
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct Rank<'a> {
    label: &'a str,
    count: u64,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Report<'a> {
    month: &'a str,
    collected_at: Option<i64>,
    processed_through: Option<i64>,
    totals: Counts,
    unique_visitors: u64,
    visits_approximate: bool,
    days: BTreeMap<u8, &'a Counts>,
    top_pages: Vec<Rank<'a>>,
    referrers: Vec<Rank<'a>>,
    user_agents: Vec<Rank<'a>>,
    countries: Option<Vec<Rank<'a>>>,
    statuses: BTreeMap<u16, u64>,
}

pub(super) fn report<'a>(month: &'a str, state: Option<&'a State>) -> Report<'a> {
    let mut report = Report {
        month,
        collected_at: state.map(|state| state.collected_at),
        processed_through: state.and_then(State::processed_through),
        totals: Counts::default(),
        unique_visitors: 0,
        visits_approximate: false,
        days: BTreeMap::new(),
        top_pages: Vec::new(),
        referrers: Vec::new(),
        user_agents: Vec::new(),
        countries: None,
        statuses: BTreeMap::new(),
    };
    if let Some(data) = state.and_then(|state| state.months.get(month)) {
        for (day, counts) in &data.days {
            report.totals.add(counts);
            report.days.insert(*day, counts);
        }
        report.unique_visitors = data.unique_visitors(report.totals.visits);
        report.visits_approximate = data.visits_approximate;
        report.top_pages = data.pages.top();
        report.referrers = data.referrers.top();
        report.user_agents = data.user_agents.top();
        report.countries = data.geoip.then(|| data.countries.top());
        report.statuses.clone_from(&data.statuses);
    }
    report
}

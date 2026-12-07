//! The typed server catalog the clients browse (NFR-40, FR-127M,
//! FR-127RA): countries → cities → servers, derived by the daemon from
//! the cached upstream list. Clients render these types and never keep a
//! hand-copied server model of their own.
//!
//! The daemon serves rows in pages ([`ServerCatalogPage`], one IPC frame
//! each); the SDK reassembles them and builds the tree with the one
//! shared [`ServerCatalog::from_rows`].

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::proto::{RpcError, RpcErrorCode, SelectedServer, SelectionFeature};

/// The message prefix of the refusal a later listing page gets when the
/// cached catalog changed since the first page
/// ([`RpcErrorCode::InvalidParams`]): the reader restarts the listing.
/// Part of the wire contract; build the refusal with
/// [`catalog_revision_changed`] and recognize it with
/// [`is_catalog_revision_changed`], never by hand.
pub const CATALOG_REVISION_CHANGED: &str = "catalog-revision-changed";

/// The refusal for a listing page whose revision is no longer the
/// cached one (see [`CATALOG_REVISION_CHANGED`]).
pub fn catalog_revision_changed() -> RpcError {
    RpcError::new(
        RpcErrorCode::InvalidParams,
        format!(
            "{CATALOG_REVISION_CHANGED}: the server catalog changed since the first page; \
             restart the listing"
        ),
    )
}

/// Whether `error` is the [`catalog_revision_changed`] refusal.
pub fn is_catalog_revision_changed(error: &RpcError) -> bool {
    error.code == RpcErrorCode::InvalidParams
        && error
            .message
            .strip_prefix(CATALOG_REVISION_CHANGED)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
}

/// The filters a server listing applies (FR-127RA's `--country`,
/// `--city`, `--feature` and `--max-load`). Every filter is applied by
/// the daemon, never by a client.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ServerFilter {
    /// Only servers exiting in this country (uppercase ISO 3166-1
    /// alpha-2; anything else refuses typed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Only servers in this city (the catalog spelling, ASCII
    /// case-insensitive, as the `city` connect target matches).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// Required features: every one must hold.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<SelectionFeature>,
    /// Only servers whose load is at most this percentage. A server
    /// with no published load is excluded while this is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_load: Option<u8>,
    /// Also list servers that are offline, in maintenance or of unknown
    /// status (default: online only).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub include_offline: bool,
}

/// The catalog-exposed feature bits of one server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ServerFeatureFlags {
    /// Secure Core (the routed shape or the catalog bit).
    pub secure_core: bool,
    /// Tor over VPN.
    pub tor: bool,
    /// P2P-friendly.
    pub p2p: bool,
    /// Streaming-capable.
    pub streaming: bool,
    /// IPv6-capable.
    pub ipv6: bool,
    /// Restricted (the catalog's restricted bit).
    pub restricted: bool,
}

/// A server's availability as the catalog reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ServerStatus {
    /// Online with at least one online physical server.
    Online,
    /// Reported offline, or every physical server is down (the
    /// official clients' "under maintenance").
    Maintenance,
    /// The catalog carries no status (never treated as online).
    Unknown,
}

/// Why the account cannot connect to a listed server (FR-23S). A locked
/// server stays listed (FR-127M); the lock explains it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ServerLock {
    /// The server's tier is above the account's plan tier.
    AccountTier,
    /// The server is a plan-gated feature (Secure Core, P2P, Tor) the
    /// plan does not include.
    PlanFeature,
}

/// One logical server row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ServerEntry {
    /// The logical server ID.
    pub id: String,
    /// The display name (`UK#42`, `CH-SE#1`, ...).
    pub name: String,
    /// The route's entry country (equals the exit outside Secure Core).
    pub entry_country: String,
    /// The exit country — the canonical location.
    pub exit_country: String,
    /// The city, when exposed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// The state or region, when exposed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// The published load percentage, when exposed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load: Option<u8>,
    /// The minimum plan tier (0 free .. 3 PM).
    pub tier: i8,
    /// The catalog feature bits.
    pub features: ServerFeatureFlags,
    /// The availability.
    pub status: ServerStatus,
    /// Why the account cannot use it, when it cannot. Absent both when
    /// the server is usable and when the entitlement is unknown (see
    /// [`ServerCatalogPage::entitlement_known`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked: Option<ServerLock>,
}

/// The cached catalog revision a listing was read from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CatalogRevision {
    /// The revision's `ETag`, when the upstream sent one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// When the revision was fetched (Unix seconds).
    pub fetched_unix: u64,
}

/// One page of a server listing. The rows of every page, in order, are
/// the whole filtered listing; a page from a different revision means
/// the catalog changed mid-read and the reader starts again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ServerCatalogPage {
    /// The revision the rows come from; absent when nothing is cached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<CatalogRevision>,
    /// Whether an entitlement snapshot marked the locks. `false` means
    /// no row carries a lock because the plan is not known, not because
    /// every server is usable.
    pub entitlement_known: bool,
    /// This page's rows, sorted by exit country, city, load (unknown
    /// last) and name.
    pub rows: Vec<ServerEntry>,
    /// Where the next page starts; absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
    /// How many rows the whole filtered listing has.
    pub total_rows: u64,
    /// The server core selection picks as fastest under the same
    /// filters (FR-127RA), on the first page when it was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fastest: Option<SelectedServer>,
    /// Why there is no fastest pick when one was asked for (the
    /// refusal `select` would give: no catalog, no eligible server, a
    /// missing entitlement, ...). The pick is best-effort: the rows are
    /// served either way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fastest_refusal: Option<RpcError>,
}

/// A city and its servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CityNode {
    /// The city name; absent for the servers with no city.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// How many servers the city has in the listing.
    pub server_count: u64,
    /// The lowest published load among them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_load: Option<u8>,
    /// The servers, lowest load first.
    pub servers: Vec<ServerEntry>,
}

/// A country and its cities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CountryNode {
    /// The exit country code.
    pub code: String,
    /// How many servers the country has in the listing.
    pub server_count: u64,
    /// The lowest published load among them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_load: Option<u8>,
    /// Whether every listed server is locked for the account.
    pub all_locked: bool,
    /// The cities, by name (servers with no city last).
    pub cities: Vec<CityNode>,
}

/// The whole filtered listing as a tree: countries → cities → servers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ServerCatalog {
    /// The revision the listing comes from; absent when nothing is
    /// cached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<CatalogRevision>,
    /// Whether an entitlement snapshot marked the locks.
    pub entitlement_known: bool,
    /// The fastest pick under the same filters, when asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fastest: Option<SelectedServer>,
    /// Why there is no fastest pick when one was asked for (see
    /// [`ServerCatalogPage::fastest_refusal`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fastest_refusal: Option<RpcError>,
    /// The countries, by code.
    pub countries: Vec<CountryNode>,
}

/// The listing order: exit country, city (no city last), load (unknown
/// last), name. The daemon sorts its rows with it and the tree builder
/// relies on it.
pub fn row_order(a: &ServerEntry, b: &ServerEntry) -> std::cmp::Ordering {
    let city = |row: &ServerEntry| (row.city.is_none(), row.city.clone());
    let load = |row: &ServerEntry| (row.load.is_none(), row.load);
    a.exit_country
        .cmp(&b.exit_country)
        .then_with(|| city(a).cmp(&city(b)))
        .then_with(|| load(a).cmp(&load(b)))
        .then_with(|| a.name.cmp(&b.name))
}

fn min_load(rows: &[ServerEntry]) -> Option<u8> {
    rows.iter().filter_map(|row| row.load).min()
}

impl ServerCatalog {
    /// Builds the tree from listing rows. Pure and shared by every
    /// client, so no client groups servers its own way. The rows are
    /// sorted with [`row_order`] first, whatever order they came in.
    pub fn from_rows(
        revision: Option<CatalogRevision>,
        entitlement_known: bool,
        fastest: Option<SelectedServer>,
        mut rows: Vec<ServerEntry>,
    ) -> Self {
        rows.sort_by(row_order);
        let mut countries: Vec<CountryNode> = Vec::new();
        for row in rows {
            if countries
                .last()
                .is_none_or(|country| country.code != row.exit_country)
            {
                countries.push(CountryNode {
                    code: row.exit_country.clone(),
                    server_count: 0,
                    min_load: None,
                    all_locked: true,
                    cities: Vec::new(),
                });
            }
            let country = countries.last_mut().expect("pushed above");
            if country
                .cities
                .last()
                .is_none_or(|city| city.name != row.city)
            {
                country.cities.push(CityNode {
                    name: row.city.clone(),
                    server_count: 0,
                    min_load: None,
                    servers: Vec::new(),
                });
            }
            let city = country.cities.last_mut().expect("pushed above");
            city.servers.push(row);
        }
        for country in &mut countries {
            for city in &mut country.cities {
                city.server_count = city.servers.len() as u64;
                city.min_load = min_load(&city.servers);
            }
            country.server_count = country.cities.iter().map(|city| city.server_count).sum();
            country.min_load = country.cities.iter().filter_map(|city| city.min_load).min();
            country.all_locked = country
                .cities
                .iter()
                .flat_map(|city| city.servers.iter())
                .all(|server| server.locked.is_some());
        }
        Self {
            revision,
            entitlement_known,
            fastest,
            fastest_refusal: None,
            countries,
        }
    }

    /// Every server in the tree, in listing order.
    pub fn servers(&self) -> impl Iterator<Item = &ServerEntry> {
        self.countries
            .iter()
            .flat_map(|country| country.cities.iter())
            .flat_map(|city| city.servers.iter())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, country: &str, city: Option<&str>, load: Option<u8>) -> ServerEntry {
        ServerEntry {
            id: format!("id-{name}"),
            name: name.into(),
            entry_country: country.into(),
            exit_country: country.into(),
            city: city.map(str::to_owned),
            state: None,
            load,
            tier: 0,
            features: ServerFeatureFlags::default(),
            status: ServerStatus::Online,
            locked: None,
        }
    }

    #[test]
    fn rows_group_into_countries_and_cities_with_counts_and_loads() {
        let mut locked = row("SE#2", "SE", Some("Stockholm"), Some(30));
        locked.locked = Some(ServerLock::AccountTier);
        let mut also_locked = row("SE#1", "SE", None, None);
        also_locked.locked = Some(ServerLock::PlanFeature);
        let rows = vec![
            row("CH#3", "CH", Some("Zurich"), Some(70)),
            locked,
            row("CH#1", "CH", Some("Geneva"), Some(40)),
            row("CH#2", "CH", Some("Zurich"), None),
            also_locked,
            row("CH#4", "CH", Some("Zurich"), Some(10)),
        ];
        let catalog = ServerCatalog::from_rows(None, true, None, rows);
        let codes: Vec<&str> = catalog.countries.iter().map(|c| c.code.as_str()).collect();
        assert_eq!(codes, ["CH", "SE"]);
        let ch = &catalog.countries[0];
        assert_eq!(ch.server_count, 4);
        assert_eq!(ch.min_load, Some(10));
        assert!(!ch.all_locked);
        let cities: Vec<Option<&str>> = ch.cities.iter().map(|c| c.name.as_deref()).collect();
        assert_eq!(cities, [Some("Geneva"), Some("Zurich")]);
        let zurich: Vec<&str> = ch.cities[1]
            .servers
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(zurich, ["CH#4", "CH#3", "CH#2"], "load order, unknown last");
        assert_eq!(ch.cities[1].min_load, Some(10));
        let se = &catalog.countries[1];
        assert!(se.all_locked);
        assert_eq!(se.cities.last().unwrap().name, None, "no city sorts last");
        assert_eq!(catalog.servers().count(), 6);
    }

    #[test]
    fn an_empty_listing_is_an_empty_tree() {
        let catalog = ServerCatalog::from_rows(None, false, None, Vec::new());
        assert!(catalog.countries.is_empty());
        assert!(!catalog.entitlement_known);
    }

    #[test]
    fn filter_and_page_wire_shapes() {
        let filter = ServerFilter {
            country: Some("CH".into()),
            features: vec![SelectionFeature::P2p],
            max_load: Some(60),
            ..ServerFilter::default()
        };
        let json = serde_json::to_value(&filter).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"country": "CH", "features": ["p2p"], "max_load": 60})
        );
        let back: ServerFilter = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(back, ServerFilter::default());

        let mut entry = row("CH#1", "CH", Some("Zurich"), Some(5));
        entry.status = ServerStatus::Maintenance;
        entry.locked = Some(ServerLock::PlanFeature);
        let page = ServerCatalogPage {
            revision: Some(CatalogRevision {
                etag: Some("\"r1\"".into()),
                fetched_unix: 7,
            }),
            entitlement_known: true,
            rows: vec![entry],
            next_offset: Some(1),
            total_rows: 2,
            fastest: None,
            fastest_refusal: None,
        };
        let json = serde_json::to_value(&page).unwrap();
        assert_eq!(json["rows"][0]["status"], "maintenance");
        assert_eq!(json["rows"][0]["locked"], "plan-feature");
        let back: ServerCatalogPage = serde_json::from_value(json).unwrap();
        assert_eq!(back, page);
    }

    /// The restart signal is part of the wire contract: its prefix and
    /// code are pinned, it round-trips, and nothing else matches it.
    #[test]
    fn the_revision_change_refusal_is_pinned() {
        assert_eq!(CATALOG_REVISION_CHANGED, "catalog-revision-changed");
        let refusal = catalog_revision_changed();
        assert_eq!(refusal.code, RpcErrorCode::InvalidParams);
        assert!(refusal.message.starts_with("catalog-revision-changed: "));
        let back: RpcError =
            serde_json::from_value(serde_json::to_value(&refusal).unwrap()).unwrap();
        assert!(is_catalog_revision_changed(&back));
        assert!(!is_catalog_revision_changed(&RpcError::new(
            RpcErrorCode::Internal,
            refusal.message.clone()
        )));
        assert!(!is_catalog_revision_changed(&RpcError::new(
            RpcErrorCode::InvalidParams,
            "catalog-revision-changedness"
        )));
    }

    /// A refused fastest pick rides beside the rows, typed.
    #[test]
    fn a_fastest_refusal_rides_beside_the_rows() {
        let page = ServerCatalogPage {
            revision: None,
            entitlement_known: true,
            rows: vec![row("JP#1", "JP", None, Some(5))],
            next_offset: None,
            total_rows: 1,
            fastest: None,
            fastest_refusal: Some(RpcError::new(
                RpcErrorCode::NoEligibleServer,
                "no server is eligible",
            )),
        };
        let json = serde_json::to_value(&page).unwrap();
        assert_eq!(json["fastest_refusal"]["code"], "no-eligible-server");
        let back: ServerCatalogPage = serde_json::from_value(json).unwrap();
        assert_eq!(back, page);
        let absent: ServerCatalogPage = serde_json::from_value(serde_json::json!({
            "entitlement_known": false, "rows": [], "total_rows": 0
        }))
        .unwrap();
        assert_eq!(absent.fastest_refusal, None);
    }
}

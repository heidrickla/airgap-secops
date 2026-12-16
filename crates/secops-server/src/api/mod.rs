//! The routes of docs/API.md beyond sessions, users and audit (in `web`).
//! Roles: viewer reads; analyst works alerts and incidents, runs playbooks
//! and manages intel and dashboards; admin edits rules, playbooks, users and
//! connectors. Every write is audited.

pub mod analyst;
pub mod cases;
pub mod connectors;
pub mod contain;
pub mod crown;
pub mod dashboards;
pub mod deception;
pub mod detect;
pub mod edr;
pub mod entities;
pub mod geo;
pub mod ingest;
pub mod installers;
pub mod integrity;
pub mod intel;
pub mod network;
pub mod overview;
pub mod playbooks;
pub mod search;
pub mod sigma;
pub mod validation;

use crate::app::App;
use axum::Router;
use axum::routing::{get, post};
use std::sync::Arc;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/search", post(search::search))
        .route("/api/events/{id}", get(search::event))
        .route("/api/fields", get(search::fields))
        .route(
            "/api/saved",
            get(search::saved_list).post(search::saved_create),
        )
        .route(
            "/api/saved/{id}",
            axum::routing::delete(search::saved_delete),
        )
        .route("/api/overview", get(overview::overview))
        .route("/api/sources", get(overview::sources))
        .route("/api/alerts", get(cases::alerts))
        .route("/api/alerts/{id}", get(cases::alert))
        .route("/api/incidents", get(cases::incidents))
        .route(
            "/api/incidents/{id}",
            get(cases::incident).patch(cases::incident_update),
        )
        .route("/api/incidents/{id}/notes", post(cases::note))
        .route("/api/incidents/{id}/attach", post(cases::attach))
        .route("/api/kpis", get(cases::kpis))
        .route("/api/entities/risk", get(entities::risk))
        .route("/api/entities/{entity}", get(entities::entity))
        .route("/api/rules", get(detect::list))
        .route("/api/rules/test", post(detect::test))
        .route(
            "/api/rules/{id}",
            get(detect::get)
                .put(detect::put)
                .patch(detect::toggle)
                .delete(detect::delete),
        )
        .route("/api/attack", get(detect::attack))
        .route("/api/playbooks", get(playbooks::list))
        .route(
            "/api/playbooks/{id}",
            get(playbooks::get)
                .put(playbooks::put)
                .delete(playbooks::delete),
        )
        .route("/api/playbooks/{id}/run", post(playbooks::run))
        .route("/api/runs", get(playbooks::runs))
        .route("/api/runs/{id}/approve", post(playbooks::approve))
        .route("/api/intel", get(intel::list).post(intel::add))
        .route("/api/intel/feeds", get(intel::feeds))
        .route("/api/intel/{id}", axum::routing::delete(intel::delete))
        .route("/api/dashboards", get(dashboards::list))
        .route(
            "/api/dashboards/{id}",
            get(dashboards::get)
                .put(dashboards::put)
                .delete(dashboards::delete),
        )
        .route("/api/connectors", get(connectors::list))
        .route(
            "/api/connectors/{name}",
            get(connectors::get)
                .put(connectors::put)
                .delete(connectors::delete),
        )
        .route("/api/ingest", post(ingest::ingest))
        .merge(edr::routes())
        .route("/api/network/summary", get(network::summary))
        .route("/api/network/assets", get(network::assets))
        .route("/api/network/assets/{id}", get(network::asset))
        .route("/api/network/beacons", get(network::beacons))
        .route("/api/network/findings", get(network::list_findings))
        .route("/api/network/flow", get(network::flow))
        .merge(intel::routes())
        .merge(crate::xdr::routes())
        .merge(analyst::routes())
        .merge(integrity::routes())
        .merge(contain::routes())
        .merge(sigma::routes())
        .merge(crown::routes())
        .merge(deception::routes())
        .merge(validation::routes())
        .merge(crate::hunt::routes())
        .merge(crate::noise::api::routes())
        .merge(crate::notify::routes())
        .merge(geo::routes())
        .merge(crate::updates::routes())
        .merge(crate::updates::agent_routes())
        .merge(installers::routes())
}

/// Routes that take large bodies.
pub fn import_routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/intel/import", post(intel::import))
        .merge(sigma::import_routes())
        .route(
            "/api/network/pcap",
            post(network::pcap_upload).get(network::pcap_download),
        )
}

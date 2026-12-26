use askama::Template;

use super::assets::{AssetUrls, urls};
use super::scope::ScopeView;
use super::view::{
    DashboardView, FindingDetailView, FindingsView, HostExportView, HostView, ScanView, ToggleView,
};
use crate::store::FindingId;

pub(crate) struct Chrome {
    pub active_nav: &'static str,
    pub nav_qs: String,
    pub assets: &'static AssetUrls,
    pub read_only: bool,
}

impl Chrome {
    #[must_use]
    pub(crate) fn new(active_nav: &'static str, nav_qs: String, read_only: bool) -> Self {
        Self {
            active_nav,
            nav_qs,
            assets: urls(),
            read_only,
        }
    }

    #[must_use]
    pub(crate) fn bare() -> Self {
        Self::new("", String::new(), false)
    }
}

#[derive(Template)]
#[template(path = "dashboard.html")]
pub(crate) struct DashboardPage {
    pub chrome: Chrome,
    pub scope: ScopeView,
    pub v: DashboardView,
}

#[derive(Template)]
#[template(path = "findings.html")]
pub(crate) struct FindingsPage {
    pub chrome: Chrome,
    pub v: FindingsView,
}

#[derive(Template)]
#[template(path = "partials/findings_fragment.html")]
pub(crate) struct FindingsFragment {
    pub v: FindingsView,
}

#[derive(Template)]
#[template(path = "hosts.html")]
pub(crate) struct HostsPage {
    pub chrome: Chrome,
    pub scope: ScopeView,
    pub hosts: Vec<HostView>,
}

#[derive(Template)]
#[template(path = "partials/host_exports.html")]
pub(crate) struct HostExportsFragment {
    pub exports: Vec<HostExportView>,
}

#[derive(Template)]
#[template(path = "scans.html")]
pub(crate) struct ScansPage {
    pub chrome: Chrome,
    pub scans: Vec<ScanView>,
}

#[derive(Template)]
#[template(path = "partials/finding_detail.html")]
pub(crate) struct FindingDetailFragment {
    pub d: FindingDetailView,
}

#[derive(Template)]
#[template(path = "partials/note_saved.html")]
pub(crate) struct NoteSaved;

#[derive(Template)]
#[template(path = "partials/star_button.html")]
pub(crate) struct StarButton {
    pub id: FindingId,
    pub star: ToggleView,
}

#[derive(Template)]
#[template(path = "partials/review_button.html")]
pub(crate) struct ReviewButton {
    pub id: FindingId,
    pub review: ToggleView,
}

#[derive(Template)]
#[template(path = "error.html")]
pub(crate) struct ErrorPage {
    pub chrome: Chrome,
    pub status: u16,
    pub title: &'static str,
    pub message: String,
}

#[derive(Template)]
#[template(path = "auth/unauthorized.html")]
pub(crate) struct UnauthorizedPage {
    pub css: &'static str,
    pub theme_js: &'static str,
}

#[derive(Template)]
#[template(path = "auth/landing.html")]
pub(crate) struct LandingPage {
    pub css: &'static str,
    pub theme_js: &'static str,
    pub target: String,
}

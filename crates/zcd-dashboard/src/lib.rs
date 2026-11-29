//! The local read-only dashboard of `zcd dashboard`.
//!
//! * One process, one listener on `127.0.0.1` (a free port the CLI prints). Requests whose `Host`
//!   is not `127.0.0.1:<port>` or `localhost:<port>` get 403, so a web page elsewhere cannot
//!   read it through DNS rebinding; only GET and HEAD are served (anything else is 405) and
//!   there is no route that changes anything.
//! * Another user of the same machine can reach the port too, so every route also needs the
//!   run's [`AccessToken`] (32 random bytes, printed once in the URL): the first request with it
//!   gets an `HttpOnly; SameSite=Strict` cookie and a redirect without it, later requests carry
//!   the cookie, and a request with neither, or a wrong token, gets 403. A request whose
//!   `Sec-Fetch-Site` names another site (or another port, `same-site`) gets 403 as well.
//! * Four screens: Overview (`/`), Services, Data and Warnings. A screen's route answers at once
//!   with its shell, without reading anything: a "loading…" slot per panel and one small inline
//!   script that fetches every panel's fragment (`/panel/<screen>/<panel>`) at once and puts each
//!   in its slot as it arrives. Without JavaScript each slot links to its fragment.
//! * The panels show reads of Google Cloud (and Neon) with the user's credentials: the inventory
//!   of `zcd ls`, Cloud Monitoring and the audit of `zcd audit`, every project at once, within
//!   [`PANEL_BUDGET`]. A read that fails or is late leaves "no data" and its reason; the other
//!   panels do not wait for it.
//! * Every read is shared by the panels and kept: a panel answers at once from the last good
//!   result with its age, and a result [`REFRESH_AFTER`] old is read again in the background
//!   (once, whoever asks); the next load shows it. A failed refresh keeps the good result with
//!   a note. Only the first read, and a result [`HARD_CAP`] old, are waited for. Everything is
//!   read once when the dashboard starts; after that nothing is read without a request.
//! * HTML is rendered on the server and every value from Google or Neon is escaped. Every
//!   response carries `Cache-Control: no-store`, a CSP that allows only that script (by its
//!   sha256), fetches to the dashboard itself, inline styles and `data:` images, `nosniff` and
//!   `no-referrer`.
//! * The ports come from a [`Backend`]: the CLI's Google adapters, or fakes in tests.

pub mod backend;
mod cache;
mod chart;
mod guard;
mod html;
mod load;
mod screens;
mod server;
mod token;

pub use backend::{Backend, Reads};
pub use cache::{HARD_CAP, REFRESH_AFTER};
pub use guard::PANEL_BUDGET;
pub use html::SCRIPT;
pub use server::{Dashboard, bind_local, content_security_policy, router, serve, url};
pub use token::{AccessToken, COOKIE, QUERY, TOKEN_BYTES};

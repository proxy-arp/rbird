//! Embedded static assets.

use axum::http::header;
use axum::response::{IntoResponse, Response};

fn file(ct: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, ct),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
            ),
        ],
        body,
    )
        .into_response()
}

pub async fn index() -> Response {
    file("text/html; charset=utf-8", include_str!("static/index.html"))
}
pub async fn css() -> Response {
    file("text/css; charset=utf-8", include_str!("static/app.css"))
}
pub async fn js() -> Response {
    file("application/javascript; charset=utf-8", include_str!("static/app.js"))
}
pub async fn views() -> Response {
    file("application/javascript; charset=utf-8", include_str!("static/views.js"))
}
pub async fn views2() -> Response {
    file("application/javascript; charset=utf-8", include_str!("static/views2.js"))
}

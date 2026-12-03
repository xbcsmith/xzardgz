fn build_http_clients(builder: reqwest::ClientBuilder, handle: curl::easy::Easy) {
    // ruleid: rust-http-client-verbose-enabled
    let _ = builder.connection_verbose(true);
    // ruleid: rust-http-client-verbose-enabled
    let _ = handle.verbose(true);
    // ok: verbose logging explicitly disabled
    let _ = builder.connection_verbose(false);
}

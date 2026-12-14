//! The minter's process (minter.rs): no state; the only kernel component with GitHub + OIDC JWKS egress.
fn main() {
    jarvis_kernel::serve::main("minter", |s| {
        let m =
            jarvis_kernel::minter::Minter::new(Box::new(jarvis_kernel::minter::GitHubApi::new()));
        jarvis_kernel::minter::register(s, std::sync::Arc::new(m));
        let oidc = jarvis_kernel::oidc::OidcExchanger::new(
            jarvis_kernel::oidc::OidcConfig::from_env(),
            Box::new(jarvis_kernel::oidc::HttpJwks::google()),
        );
        jarvis_kernel::oidc::register(s, std::sync::Arc::new(oidc));
        Ok(())
    });
}

//! Official TechSoe Sentinel product branding and metadata constants.

pub const PRODUCT_NAME: &str = "TECHSOE SENTINEL";
pub const TAGLINE: &str = "Security Scanner & AI Remediation Toolkit";
pub const BRAND: &str = "A Security Product by TechSoe";
pub const DEVELOPER: &str = "Alfaen";
pub const OFFICIAL_WEBSITE: &str = "https://techsoe.com";
pub const DEVELOPER_WEBSITE: &str = "https://alfaen.techsoe.com";
pub const MOTTO: &str = "Detect Vulnerabilities. Fix Securely. Verify Everything.";

pub const CLI_BANNER: &str = r#" _____   _____    ____   _   _   ____     ___    _____
|_   _| | ____|  / ___| | | | | / ___|   / _ \  | ____|
  | |   |  _|   | |     | |_| | \___ \  | | | | |  _|
  | |   | |___  | |___  |  _  |  ___) | | |_| | | |___
  |_|   |_____|  \____| |_| |_| |____/   \___/  |_____|

                   TECHSOE SENTINEL

       Security Scanner & AI Remediation Toolkit

             A Security Product by TechSoe
                  Developed by Alfaen
                  https://techsoe.com"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_contains_brand_identity() {
        assert!(CLI_BANNER.contains(PRODUCT_NAME));
        assert!(CLI_BANNER.contains(TAGLINE));
        assert!(CLI_BANNER.contains(BRAND));
        assert!(CLI_BANNER.contains(OFFICIAL_WEBSITE));
    }
}

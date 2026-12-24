//! The only network request of Sanctum: Have I Been Pwned's range API. It
//! receives the first 5 characters of a SHA-1 hash, never a password.

use std::time::Duration;

/// A padded answer is about 40 KiB.
const MAX_ANSWER_BYTES: u64 = 1024 * 1024;

pub fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(15)))
        .user_agent("Sanctum")
        .build()
        .into()
}

/// The hash suffixes known for `prefix`, or `None` if the service did not
/// answer properly.
pub fn range(agent: &ureq::Agent, prefix: &str) -> Option<String> {
    let mut answer = agent
        .get(format!("https://api.pwnedpasswords.com/range/{prefix}"))
        // Hides the number of matches from someone watching the traffic.
        .header("Add-Padding", "true")
        .call()
        .ok()?;
    if answer.status().as_u16() != 200 {
        return None;
    }
    let body = answer.body_mut().with_config().limit(MAX_ANSWER_BYTES);
    body.read_to_string().ok()
}

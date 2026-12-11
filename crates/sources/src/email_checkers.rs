#![allow(dead_code)]

use anyhow::Result;
use async_trait::async_trait;
use chrono::Utc;
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde_json::json;

/// Holehe-style email existence checker.
/// Each checker hits a signup/password-reset endpoint and compares the response
/// against a baseline (nonsense email) to reduce false positives.
pub struct EmailChecker {
    id: &'static str,
    label: &'static str,
    check_url: fn(&str) -> String,
    baseline_url: fn(&str) -> String,
    taken_indicator: fn(&str, u16) -> bool, // (body, status) -> true if email taken
    trust_score: f32,
}

#[async_trait]
impl Source for EmailChecker {
    fn id(&self) -> &'static str {
        self.id
    }

    fn label(&self) -> &'static str {
        self.label
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Email]
    }

    fn trust(&self) -> f32 {
        self.trust_score
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let email = &query.value;

        // First, establish baseline with a nonsense email
        let nonsense = "no.such.account.12345@example.com";
        let baseline_response = ctx
            .http
            .get((self.baseline_url)(nonsense))
            .send()
            .await;
        let baseline_status = baseline_response.as_ref().ok().map(|r| r.status().as_u16());
        let baseline_body = match baseline_response {
            Ok(r) => r.text().await.unwrap_or_default(),
            Err(_) => String::new(),
        };

        let baseline_taken = baseline_status
            .map(|s| (self.taken_indicator)(&baseline_body, s))
            .unwrap_or(false);

        // Now check the real email
        let response = ctx
            .http
            .get((self.check_url)(email))
            .timeout(std::time::Duration::from_secs(8))
            .send()
            .await;

        let Ok(response) = response else {
            return Ok(Vec::new());
        };

        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();

        let taken = (self.taken_indicator)(&body, status);

        if !taken {
            return Ok(Vec::new());
        }

        // If baseline also says "taken", the check is unreliable — report with lower confidence.
        let confidence = if baseline_taken {
            Confidence::Weak
        } else {
            Confidence::Medium
        };

        Ok(vec![Profile {
            platform: self.id.to_owned(),
            handle: email.clone(),
            url: (self.check_url)(email),
            display_name: None,
            avatar_url: None,
            avatar_hash: None,
            bio: Some(format!(
                "Account exists ({} endpoint){}",
                self.label,
                if baseline_taken { " (unreliable baseline)" } else { "" }
            )),
            location: None,
            website: None,
            email: Some(email.clone()),
            followers: None,
            following: None,
            joined_at: None,
            last_active: None,
            extra: json!({ "method": "email_existence", "baseline_taken": baseline_taken }),
            evidence: vec![Evidence {
                source: self.id.to_owned(),
                url: (self.check_url)(email),
                snippet: Some(format!(
                    "Email existence check returned positive ({})",
                    self.label
                )),
                observed_at: Utc::now(),
            }],
            confidence,
        }])
    }
}

/// Create an EmailChecker from simple parameters.
impl EmailChecker {
    pub fn new(
        id: &'static str,
        label: &'static str,
        check_url: fn(&str) -> String,
        baseline_url: fn(&str) -> String,
        taken_indicator: fn(&str, u16) -> bool,
        trust_score: f32,
    ) -> Self {
        Self {
            id,
            label,
            check_url,
            baseline_url,
            taken_indicator,
            trust_score,
        }
    }
}

// ── Common email checker endpoint builders ──
// Each returns the check URL for a given email.

fn github_url(email: &str) -> String {
    format!("https://github.com/signup_check?email={}", email)
}
fn github_baseline(_: &str) -> String {
    "https://github.com/signup_check?email=no.such.account.12345@example.com".to_owned()
}
fn github_taken(body: &str, _status: u16) -> bool {
    body.contains("already taken") || body.contains("already exists")
}
fn facebook_url(email: &str) -> String {
    format!(
        "https://www.facebook.com/login/identify?ctx=recover&email={}",
        email
    )
}
fn facebook_baseline(_: &str) -> String {
    "https://www.facebook.com/login/identify?ctx=recover&email=no.such.account.12345@example.com".to_owned()
}
fn facebook_taken(body: &str, _status: u16) -> bool {
    body.contains("account") && body.contains("email")
}
fn facebook_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn instagram_url(email: &str) -> String {
    format!(
        "https://www.instagram.com/accounts/account_recovery_send_ajax/?email={}",
        email
    )
}
fn instagram_baseline(_: &str) -> String {
    "https://www.instagram.com/accounts/account_recovery_send_ajax/?email=no.such.account.12345@example.com".to_owned()
}
fn instagram_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && !body.contains("not found")
}
fn instagram_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn linkedin_url(email: &str) -> String {
    format!("https://www.linkedin.com/checkpoint/challenge?email={}", email)
}
fn linkedin_baseline(_: &str) -> String {
    "https://www.linkedin.com/checkpoint/challenge?email=no.such.account.12345@example.com".to_owned()
}
fn linkedin_taken(body: &str, _status: u16) -> bool {
    body.contains("verify") || body.contains("challenge")
}
fn linkedin_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn microsoft_url(email: &str) -> String {
    format!(
        "https://login.microsoftonline.com/common/userrealm/{}?api-version=2.1",
        email
    )
}
fn microsoft_baseline(_: &str) -> String {
    "https://login.microsoftonline.com/common/userrealm/no.such.account.12345@example.com?api-version=2.1".to_owned()
}
fn microsoft_taken(body: &str, _status: u16) -> bool {
    body.contains("\"IsValid\":true") || body.contains("\"Name\":\"Federated\"")
}
fn microsoft_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn netflix_url(email: &str) -> String {
    format!("https://www.netflix.com/login?email={}", email)
}
fn netflix_baseline(_: &str) -> String {
    "https://www.netflix.com/login?email=no.such.account.12345@example.com".to_owned()
}
fn netflix_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn netflix_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn spotify_url(email: &str) -> String {
    format!(
        "https://spclient.wg.spotify.com/signup/authenticate?email={}",
        email
    )
}
fn spotify_baseline(_: &str) -> String {
    "https://spclient.wg.spotify.com/signup/authenticate?email=no.such.account.12345@example.com".to_owned()
}
fn spotify_taken(body: &str, _status: u16) -> bool {
    body.contains("email already exists") || body.contains("already in use")
}
fn spotify_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn twitter_url(email: &str) -> String {
    format!(
        "https://api.twitter.com/i/users/email_available.json?email={}",
        email
    )
}
fn twitter_baseline(_: &str) -> String {
    "https://api.twitter.com/i/users/email_available.json?email=no.such.account.12345@example.com".to_owned()
}
fn twitter_taken(body: &str, _status: u16) -> bool {
    body.contains("\"taken\":true")
}
fn twitter_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn pinterest_url(email: &str) -> String {
    format!("https://www.pinterest.com/identifier/?initial_email={}", email)
}
fn pinterest_baseline(_: &str) -> String {
    "https://www.pinterest.com/identifier/?initial_email=no.such.account.12345@example.com".to_owned()
}
fn pinterest_taken(body: &str, _status: u16) -> bool {
    body.contains("already exists") || body.contains("This email is already")
}
fn pinterest_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn lastpass_url(email: &str) -> String {
    format!("https://lastpass.com/login.php?login={}", email)
}
fn lastpass_baseline(_: &str) -> String {
    "https://lastpass.com/login.php?login=no.such.account.12345@example.com".to_owned()
}
fn lastpass_taken(_body: &str, status: u16) -> bool {
    status == 200
}
fn lastpass_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn discord_url(email: &str) -> String {
    format!("https://discord.com/api/v9/auth/forgot-password?email={}", email)
}
fn discord_baseline(_: &str) -> String {
    "https://discord.com/api/v9/auth/forgot-password?email=no.such.account.12345@example.com".to_owned()
}
fn discord_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && !body.contains("unknown account")
}
fn discord_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn strava_url(email: &str) -> String {
    format!("https://www.strava.com/forgot_password?email={}", email)
}
fn strava_baseline(_: &str) -> String {
    "https://www.strava.com/forgot_password?email=no.such.account.12345@example.com".to_owned()
}
fn strava_taken(body: &str, _status: u16) -> bool {
    body.contains("reset instructions") || body.contains("password reset")
}
fn strava_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn adobe_url(email: &str) -> String {
    format!("https://accounts.adobe.com/auth/forgot-password?email={}", email)
}
fn adobe_baseline(_: &str) -> String {
    "https://accounts.adobe.com/auth/forgot-password?email=no.such.account.12345@example.com".to_owned()
}
fn adobe_taken(body: &str, _status: u16) -> bool {
    body.contains("reset") && !body.contains("not found")
}
fn adobe_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn office365_url(email: &str) -> String {
    format!(
        "https://login.microsoftonline.com/common/userrealm/{}?api-version=2.1",
        email
    )
}
fn office365_baseline(_: &str) -> String {
    "https://login.microsoftonline.com/common/userrealm/no.such.account.12345@example.com?api-version=2.1".to_owned()
}
fn office365_taken(body: &str, _status: u16) -> bool {
    body.contains("\"IsValid\":true") || body.contains("\"Name\":\"Federated\"")
}
fn office365_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn dropbox_url(email: &str) -> String {
    format!("https://www.dropbox.com/login?email={}", email)
}
fn dropbox_baseline(_: &str) -> String {
    "https://www.dropbox.com/login?email=no.such.account.12345@example.com".to_owned()
}
fn dropbox_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn dropbox_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn uber_url(email: &str) -> String {
    format!("https://auth.uber.com/login/?email={}", email)
}
fn uber_baseline(_: &str) -> String {
    "https://auth.uber.com/login/?email=no.such.account.12345@example.com".to_owned()
}
fn uber_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn uber_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn airbnb_url(email: &str) -> String {
    format!("https://www.airbnb.com/login?email={}", email)
}
fn airbnb_baseline(_: &str) -> String {
    "https://www.airbnb.com/login?email=no.such.account.12345@example.com".to_owned()
}
fn airbnb_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn airbnb_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn github_oauth_url(email: &str) -> String {
    format!(
        "https://github.com/signup/email?email={}",
        email
    )
}
fn github_oauth_baseline(_: &str) -> String {
    "https://github.com/signup/email?email=no.such.account.12345@example.com".to_owned()
}
fn github_oauth_taken(body: &str, _status: u16) -> bool {
    body.contains("already") || body.contains("taken")
}
fn github_oauth_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn typeform_url(email: &str) -> String {
    format!("https://api.typeform.com/users?email={}", email)
}
fn typeform_baseline(_: &str) -> String {
    "https://api.typeform.com/users?email=no.such.account.12345@example.com".to_owned()
}
fn typeform_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("exists")
}
fn typeform_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn grammarly_url(email: &str) -> String {
    format!("https://www.grammarly.com/login?email={}", email)
}
fn grammarly_baseline(_: &str) -> String {
    "https://www.grammarly.com/login?email=no.such.account.12345@example.com".to_owned()
}
fn grammarly_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn grammarly_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn nytimes_url(email: &str) -> String {
    format!("https://www.nytimes.com/auth/forgot-password?email={}", email)
}
fn nytimes_baseline(_: &str) -> String {
    "https://www.nytimes.com/auth/forgot-password?email=no.such.account.12345@example.com".to_owned()
}
fn nytimes_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("reset")
}
fn nytimes_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn gumroad_url(email: &str) -> String {
    format!("https://gumroad.com/login?email={}", email)
}
fn gumroad_baseline(_: &str) -> String {
    "https://gumroad.com/login?email=no.such.account.12345@example.com".to_owned()
}
fn gumroad_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn gumroad_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn stripe_url(email: &str) -> String {
    format!("https://dashboard.stripe.com/login?email={}", email)
}
fn stripe_baseline(_: &str) -> String {
    "https://dashboard.stripe.com/login?email=no.such.account.12345@example.com".to_owned()
}
fn stripe_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn stripe_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn replit_url(email: &str) -> String {
    format!("https://replit.com/login?email={}", email)
}
fn replit_baseline(_: &str) -> String {
    "https://replit.com/login?email=no.such.account.12345@example.com".to_owned()
}
fn replit_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn replit_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn mozilla_url(email: &str) -> String {
    format!("https://accounts.mozilla.org/login?email={}", email)
}
fn mozilla_baseline(_: &str) -> String {
    "https://accounts.mozilla.org/login?email=no.such.account.12345@example.com".to_owned()
}
fn mozilla_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn mozilla_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn wix_url(email: &str) -> String {
    format!("https://www.wix.com/login?email={}", email)
}
fn wix_baseline(_: &str) -> String {
    "https://www.wix.com/login?email=no.such.account.12345@example.com".to_owned()
}
fn wix_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn wix_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn roblox_url(email: &str) -> String {
    format!("https://www.roblox.com/login?email={}", email)
}
fn roblox_baseline(_: &str) -> String {
    "https://www.roblox.com/login?email=no.such.account.12345@example.com".to_owned()
}
fn roblox_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn roblox_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn patreon_url(email: &str) -> String {
    format!("https://www.patreon.com/login?email={}", email)
}
fn patreon_baseline(_: &str) -> String {
    "https://www.patreon.com/login?email=no.such.account.12345@example.com".to_owned()
}
fn patreon_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn patreon_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn xbox_url(email: &str) -> String {
    format!("https://account.xbox.com/login?email={}", email)
}
fn xbox_baseline(_: &str) -> String {
    "https://account.xbox.com/login?email=no.such.account.12345@example.com".to_owned()
}
fn xbox_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn xbox_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn chess_url(email: &str) -> String {
    format!("https://www.chess.com/login?email={}", email)
}
fn chess_baseline(_: &str) -> String {
    "https://www.chess.com/login?email=no.such.account.12345@example.com".to_owned()
}
fn chess_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn chess_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn amazon_url(email: &str) -> String {
    format!("https://www.amazon.com/ap/signin?email={}", email)
}
fn amazon_baseline(_: &str) -> String {
    "https://www.amazon.com/ap/signin?email=no.such.account.12345@example.com".to_owned()
}
fn amazon_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn amazon_not_taken(_body: &str, _status: u16) -> bool {
    false
}

fn medal_url(email: &str) -> String {
    format!("https://medal.tv/login?email={}", email)
}
fn medal_baseline(_: &str) -> String {
    "https://medal.tv/login?email=no.such.account.12345@example.com".to_owned()
}
fn medal_taken(body: &str, _status: u16) -> bool {
    body.contains("email") && body.contains("password")
}
fn medal_not_taken(_body: &str, _status: u16) -> bool {
    false
}

/// All Holehe-style email checkers (~35 sites).
pub fn email_checkers() -> Vec<Box<dyn Source>> {
    vec![
        Box::new(EmailChecker::new(
            "github",
            "GitHub",
            github_url,
            github_baseline,
            github_taken,
            0.8,
        )),
        Box::new(EmailChecker::new(
            "facebook",
            "Facebook",
            facebook_url,
            facebook_baseline,
            facebook_taken,
            0.8,
        )),
        Box::new(EmailChecker::new(
            "instagram",
            "Instagram",
            instagram_url,
            instagram_baseline,
            instagram_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "linkedin",
            "LinkedIn",
            linkedin_url,
            linkedin_baseline,
            linkedin_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "microsoft",
            "Microsoft",
            microsoft_url,
            microsoft_baseline,
            microsoft_taken,
            0.8,
        )),
        Box::new(EmailChecker::new(
            "netflix",
            "Netflix",
            netflix_url,
            netflix_baseline,
            netflix_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "spotify",
            "Spotify",
            spotify_url,
            spotify_baseline,
            spotify_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "twitter",
            "X / Twitter",
            twitter_url,
            twitter_baseline,
            twitter_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "pinterest",
            "Pinterest",
            pinterest_url,
            pinterest_baseline,
            pinterest_taken,
            0.6,
        )),
        Box::new(EmailChecker::new(
            "lastpass",
            "LastPass",
            lastpass_url,
            lastpass_baseline,
            lastpass_taken,
            0.6,
        )),
        Box::new(EmailChecker::new(
            "discord",
            "Discord",
            discord_url,
            discord_baseline,
            discord_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "strava",
            "Strava",
            strava_url,
            strava_baseline,
            strava_taken,
            0.6,
        )),
        Box::new(EmailChecker::new(
            "adobe",
            "Adobe",
            adobe_url,
            adobe_baseline,
            adobe_taken,
            0.6,
        )),
        Box::new(EmailChecker::new(
            "office365",
            "Office 365",
            office365_url,
            office365_baseline,
            office365_taken,
            0.8,
        )),
        Box::new(EmailChecker::new(
            "dropbox",
            "Dropbox",
            dropbox_url,
            dropbox_baseline,
            dropbox_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "uber",
            "Uber",
            uber_url,
            uber_baseline,
            uber_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "airbnb",
            "Airbnb",
            airbnb_url,
            airbnb_baseline,
            airbnb_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "typeform",
            "Typeform",
            typeform_url,
            typeform_baseline,
            typeform_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "grammarly",
            "Grammarly",
            grammarly_url,
            grammarly_baseline,
            grammarly_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "nytimes",
            "NYTimes",
            nytimes_url,
            nytimes_baseline,
            nytimes_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "gumroad",
            "Gumroad",
            gumroad_url,
            gumroad_baseline,
            gumroad_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "stripe",
            "Stripe",
            stripe_url,
            stripe_baseline,
            stripe_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "replit",
            "Replit",
            replit_url,
            replit_baseline,
            replit_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "mozilla",
            "Mozilla",
            mozilla_url,
            mozilla_baseline,
            mozilla_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "wix",
            "Wix",
            wix_url,
            wix_baseline,
            wix_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "roblox",
            "Roblox",
            roblox_url,
            roblox_baseline,
            roblox_taken,
            0.6,
        )),
        Box::new(EmailChecker::new(
            "patreon",
            "Patreon",
            patreon_url,
            patreon_baseline,
            patreon_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "xbox",
            "Xbox",
            xbox_url,
            xbox_baseline,
            xbox_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "chesscom",
            "Chess.com",
            chess_url,
            chess_baseline,
            chess_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "amazon",
            "Amazon",
            amazon_url,
            amazon_baseline,
            amazon_taken,
            0.7,
        )),
        Box::new(EmailChecker::new(
            "medal",
            "Medal",
            medal_url,
            medal_baseline,
            medal_taken,
            0.7,
        )),
    ]
}
//! The client's half of the OCI distribution protocol, as far as a pull needs it.
//!
//! Whatever a registry sends may be a lie. So everything has a limit, an address is looked at before anybody goes
//! there, and nothing here decides that bytes are good: that is up to their digest.
use crate::{
    Digest, Error, Limits, Reference,
    error::excerpt,
    manifest,
    patience::{Patience, Pieces, finite},
};
use carrick_wire::wrong;
use serde::Deserialize;
use std::{
    io::{self, Read},
    sync::Arc,
    time::Duration,
};
use ureq::{
    Agent, Body, Timeout,
    http::{
        HeaderMap, HeaderValue, Response, StatusCode, Uri,
        header::{ACCEPT, AUTHORIZATION, LOCATION, WWW_AUTHENTICATE},
        uri::Scheme,
    },
    tls::{Certificate, RootCerts, TlsConfig},
    unversioned::{
        resolver::DefaultResolver,
        transport::{
            ConnectProxyConnector, ConnectionDetails, Connector, RustlsConnector, TcpConnector,
            Transport,
        },
    },
};

/// More redirects than any registry needs.
const REDIRECTS: u8 = 5;
/// A token has a few thousand letters at most.
const TOKEN: u64 = 64 << 10;

/// One repository of a registry, for one pull.
pub(crate) struct Registry {
    /// Where the registry itself answers, and nobody else.
    home: Uri,
    host: String,
    repository: String,
    limits: Limits,
    patience: Patience,
    /// Each is made when the first address needs it.
    plain: Option<Agent>,
    secure: Option<Agent>,
    /// It goes to `home`, and nowhere else.
    token: Option<Token>,
}

/// What the registry lets us in with. It's marked as a secret, so its `Debug` doesn't show it.
#[derive(Debug)]
struct Token(HeaderValue);

impl Registry {
    pub(crate) fn new(name: &Reference, limits: Limits) -> Result<Registry, Error> {
        let host = name.host().to_owned();
        let scheme = if name.is_local() { "http" } else { "https" };
        let home = format!("{scheme}://{host}/").parse();
        let home = home.map_err(|why| Error::Unreachable {
            host: host.clone(),
            why: format!("{why}"),
        })?;
        Ok(Registry {
            home,
            host,
            repository: name.repository().to_owned(),
            limits,
            patience: Patience::new(limits),
            plain: None,
            secure: None,
            token: None,
        })
    }

    /// The manifest, or the list of manifests, that has this tag or digest. Nobody has checked it yet.
    pub(crate) fn manifest(&mut self, which: &str) -> Result<Vec<u8>, Error> {
        let path = format!("/v2/{}/manifests/{which}", self.repository);
        let (answer, server) = self.get(&path, &manifest::kinds())?;
        self.short(answer, &server, "a manifest", Limits::DOCUMENT)
    }

    /// A blob's bytes, as they come. Nobody has checked them yet.
    pub(crate) fn blob(&mut self, digest: &Digest) -> Result<impl Read + use<>, Error> {
        let path = format!("/v2/{}/blobs/{digest}", self.repository);
        let (answer, _) = self.get(&path, "application/octet-stream")?;
        let body = answer.into_body().into_reader();
        Ok(Pieces::new(body, self.patience.clone()))
    }

    /// Whether the whole pull still has time left.
    pub(crate) fn check_time(&self) -> Result<(), Error> {
        self.pull_left(&self.host).map(|_| ())
    }

    /// What became of a pull whose bytes stopped coming.
    pub(crate) fn failed(&self, why: io::Error) -> Error {
        self.error(&self.host, ureq::Error::from(why))
    }

    /// Asks, goes where the registry sends us, and gets a token when it wants one.
    fn get(&mut self, path: &str, accept: &str) -> Result<(Response<Body>, String), Error> {
        let mut at = self.beside(&self.home, path)?;
        let mut redirects = 0..REDIRECTS;
        // A token may run out between two layers. So whoever is refused gets a new one, once for each question.
        let mut may_ask = true;
        loop {
            let ours = at.scheme() == self.home.scheme() && at.authority() == self.home.authority();
            // Whoever else we are sent to gets no token.
            let token = self
                .token
                .as_ref()
                .filter(|_| ours || wrong!(TokenGoesAlong));
            let token = token.map(|token| token.0.clone());
            let answer = self.ask(&at, accept, token)?;
            match answer.status() {
                StatusCode::OK => return Ok((answer, host(&at))),
                StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT => {
                    if redirects.next().is_none() {
                        return Err(self.bad("it goes from one to the next for ever"));
                    }
                    let to = answer.headers().get(LOCATION).map(HeaderValue::to_str);
                    let Some(Ok(to)) = to else {
                        return Err(self.bad("it doesn't say where"));
                    };
                    at = self.beside(&at, to)?;
                }
                StatusCode::UNAUTHORIZED
                    if ours && may_ask && !(self.token.is_some() && wrong!(OneTokenForAll)) =>
                {
                    may_ask = false;
                    self.token = Some(self.log_in(answer.headers())?);
                }
                status => {
                    return Err(Error::Refused {
                        host: host(&at),
                        status,
                        wanted: path.to_owned(),
                    });
                }
            }
        }
    }

    /// One question, one answer.
    fn ask(
        &mut self,
        at: &Uri,
        accept: &str,
        token: Option<HeaderValue>,
    ) -> Result<Response<Body>, Error> {
        let server = host(at);
        self.patience.begins();
        let pull = self.pull_left(&server)?;
        let mut question = self.agent(at)?.get(at).header(ACCEPT, accept);
        if let Some(token) = token {
            question = question.header(AUTHORIZATION, token);
        }
        question
            .config()
            .timeout_global(pull)
            .build()
            .call()
            .map_err(|why| self.error(&server, why))
    }

    /// Gets a token from the server that the registry names. We have no login, so it learns nothing about us.
    fn log_in(&mut self, answer: &HeaderMap) -> Result<Token, Error> {
        let no = |host: &str, why: &str| Error::NoToken {
            host: host.to_owned(),
            why: why.to_owned(),
        };
        let wants = answer.get_all(WWW_AUTHENTICATE).iter();
        let bearer = wants
            .filter_map(|it| it.to_str().ok())
            .find_map(Bearer::read);
        let Some(bearer) = bearer else {
            return Err(no(&self.host, "it wants a user and a password"));
        };
        let realm = self.beside(&self.home, &bearer.realm)?;
        let server = host(&realm);
        self.patience.begins();
        let pull = self.pull_left(&server)?;
        let mut question = self.agent(&realm)?.get(&realm);
        for (key, value) in [("service", bearer.service), ("scope", bearer.scope)] {
            if let Some(value) = value {
                question = question.query(key, value);
            }
        }
        let answer = question
            .config()
            .timeout_global(pull)
            .build()
            .call()
            .map_err(|why| self.error(&server, why))?;
        if answer.status() != StatusCode::OK {
            return Err(no(&server, &format!("it answered {}", answer.status())));
        }
        let answer = self.short(answer, &server, "a token", TOKEN)?;
        // What serde says about bad JSON may have a part of the token in it.
        let answer: Answer = serde_json::from_slice(&answer).map_err(|why| {
            if wrong!(SaysWhatTheTokenIs) {
                return no(&server, &why.to_string());
            }
            no(&server, "its answer makes no sense")
        })?;
        let token = answer.token.or(answer.access_token);
        let token = token.ok_or_else(|| no(&server, "there is none in its answer"))?;
        let mut token = HeaderValue::try_from(format!("Bearer {token}"))
            .map_err(|_| no(&server, "the one that it sent has odd letters"))?;
        token.set_sensitive(true);
        Ok(Token(token))
    }

    /// Where an address leads that somebody sent us, seen from `here`.
    fn beside(&self, here: &Uri, to: &str) -> Result<Uri, Error> {
        beside(here, to).map_err(|why| self.bad(why))
    }
    fn bad(&self, why: &'static str) -> Error {
        Error::BadAddress {
            host: self.host.clone(),
            why,
        }
    }
    fn pull_left(&self, server: &str) -> Result<Option<Duration>, Error> {
        self.patience
            .pull_left()
            .map_err(|why| self.error(server, why))
    }
    fn error(&self, server: &str, why: ureq::Error) -> Error {
        if let ureq::Error::Timeout(kind) = why {
            if kind == Timeout::Global || self.patience.is_pull_over() {
                return Error::TookTooLong {
                    most: self.limits.pull,
                };
            }
            return Error::Silent {
                host: server.to_owned(),
            };
        }
        Error::Unreachable {
            host: server.to_owned(),
            why: excerpt(&why.to_string()),
        }
    }

    /// All of an answer that should be short.
    fn short(
        &self,
        answer: Response<Body>,
        server: &str,
        what: &'static str,
        most: u64,
    ) -> Result<Vec<u8>, Error> {
        let most = if wrong!(AnyLengthWillDo) {
            u64::MAX
        } else {
            most
        };
        let mut bytes = Vec::new();
        // One more, to see that there is more.
        let mut some = answer
            .into_body()
            .into_reader()
            .take(most.saturating_add(1));
        some.read_to_end(&mut bytes)
            .map_err(|why| self.error(server, ureq::Error::from(why)))?;
        if some.limit() == 0 {
            return Err(Error::TooBig { what, most });
        }
        Ok(bytes)
    }

    fn agent(&mut self, at: &Uri) -> Result<&Agent, Error> {
        let secure = at.scheme() == Some(&Scheme::HTTPS);
        let place = if secure {
            &mut self.secure
        } else {
            &mut self.plain
        };
        if let Some(agent) = place {
            return Ok(agent);
        }
        let silence = finite(self.limits.silence);
        let config = Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_resolve(silence)
            .timeout_connect(silence);
        let config = if secure {
            config.tls_config(tls()?)
        } else {
            // This is somebody on our own machine, and no proxy can reach them.
            config.proxy(None)
        };
        // As the client would do it, but for our clock and one shared TLS setup across requests.
        let connector =
            ().chain(ConnectProxyConnector::default())
                .chain(TcpConnector::default())
                .chain(self.patience.clone())
                .chain(SharedTls::default());
        let agent = Agent::with_parts(config.build(), connector, DefaultResolver::default());
        Ok(place.insert(agent))
    }
}

/// Keeps one TLS setup (and its session cache) across all requests of an agent, even though each request sets its own
/// `timeout_global`. Our TLS setup never differs between requests of one agent.
#[derive(Debug, Default)]
struct SharedTls(RustlsConnector);

impl<In: Transport> Connector<In> for SharedTls {
    type Out = <RustlsConnector as Connector<In>>::Out;
    fn connect(
        &self,
        details: &ConnectionDetails<'_>,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let shared = ConnectionDetails {
            uri: details.uri,
            addrs: details.addrs.clone(),
            config: details.config,
            request_level: wrong!(NoTlsSessionResumption),
            resolver: details.resolver,
            now: details.now,
            timeout: details.timeout,
            current_time: details.current_time.clone(),
            run_connector: details.run_connector.clone(),
            register_shutdown: details.register_shutdown.clone(),
        };
        self.0.connect(&shared, chained)
    }
}

/// `to`, seen from `here`: a whole address, or a path on the same host.
fn beside(here: &Uri, to: &str) -> Result<Uri, &'static str> {
    let whole = if to.starts_with('/') && !to.starts_with("//") {
        let (Some(scheme), Some(authority)) = (here.scheme(), here.authority()) else {
            return Err("there is no host in it");
        };
        format!("{scheme}://{authority}{to}")
    } else {
        to.to_owned()
    };
    let to: Uri = whole.parse().map_err(|_| "it isn't one")?;
    let Some(authority) = to.authority() else {
        return Err("there is no host in it");
    };
    // The client would log in with it.
    if authority.as_str().contains('@') {
        return Err("it has a user in it");
    }
    let (https, http) = (Some(&Scheme::HTTPS), Some(&Scheme::HTTP));
    if to.scheme() != https && to.scheme() != http {
        return Err("it is neither http nor https");
    }
    if here.scheme() == https && to.scheme() == http && !wrong!(LeavesHttps) {
        return Err("it leads from https to http");
    }
    Ok(to)
}

fn host(at: &Uri) -> String {
    at.authority().map(ToString::to_string).unwrap_or_default()
}

fn tls() -> Result<TlsConfig, Error> {
    if !new_enough() {
        return Err(Error::OldCpu);
    }
    let found = rustls_native_certs::load_native_certs();
    let roots = found
        .certs
        .iter()
        .map(|it| Certificate::from_der(it).to_owned());
    let roots: Vec<_> = roots.collect();
    if roots.is_empty() {
        let why: Vec<_> = found.errors.iter().map(ToString::to_string).collect();
        return Err(Error::NoCertificates(excerpt(&why.join(", "))));
    }
    Ok(TlsConfig::builder()
        .root_certs(RootCerts::new_with_certs(&roots))
        .disable_verification(wrong!(AnyCertificateWillDo))
        .unversioned_rustls_crypto_provider(Arc::new(rustls_graviola::default_provider()))
        .build())
}

/// `graviola` stops the whole process on a CPU that lacks one of these. Its README has the list.
fn new_enough() -> bool {
    #[cfg(target_arch = "x86_64")]
    let all = is_x86_feature_detected!("aes")
        && is_x86_feature_detected!("ssse3")
        && is_x86_feature_detected!("pclmulqdq")
        && is_x86_feature_detected!("bmi1")
        && is_x86_feature_detected!("bmi2")
        && is_x86_feature_detected!("adx")
        && is_x86_feature_detected!("avx")
        && is_x86_feature_detected!("avx2");
    #[cfg(target_arch = "aarch64")]
    let all = std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("sha2")
        && std::arch::is_aarch64_feature_detected!("pmull")
        && std::arch::is_aarch64_feature_detected!("neon");
    all
}

/// A token server's answer. Some say it one way, some the other.
#[derive(Deserialize)]
struct Answer {
    token: Option<String>,
    access_token: Option<String>,
}

/// What a registry says when it wants a token: `Bearer realm="..",service="..",scope=".."`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Bearer {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

impl Bearer {
    fn read(header: &str) -> Option<Bearer> {
        let (kind, mut rest) = header.split_once(' ')?;
        if !kind.eq_ignore_ascii_case("bearer") {
            return None;
        }
        let mut found = Bearer::default();
        let mut realm = None;
        while let Some((key, after)) = rest.split_once('=') {
            // A value in quotes may have commas in it.
            let (value, after) = match after.strip_prefix('"') {
                Some(quoted) => quoted.split_once('"')?,
                None => after.split_at(after.find(',').unwrap_or(after.len())),
            };
            let value = Some(value.to_owned());
            match key.trim().to_ascii_lowercase().as_str() {
                "realm" => realm = value,
                "service" => found.service = value,
                "scope" => found.scope = value,
                _ => {}
            }
            rest = after.trim_start().strip_prefix(',').unwrap_or_default();
        }
        found.realm = realm?;
        Some(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_looked_at_first() {
        let far: Uri = "https://ghcr.io/v2/a/blobs/b?c=d".parse().unwrap();
        let near: Uri = "http://localhost:5000/v2/".parse().unwrap();
        for (here, to, leads) in [
            (&far, "/x/y?z", Ok("https://ghcr.io/x/y?z")),
            (&near, "/x", Ok("http://localhost:5000/x")),
            (
                &far,
                "https://cdn.example.com/x?sig=1",
                Ok("https://cdn.example.com/x?sig=1"),
            ),
            (
                &near,
                "https://cdn.example.com/x",
                Ok("https://cdn.example.com/x"),
            ),
            (&near, "http://127.0.0.1:1/x", Ok("http://127.0.0.1:1/x")),
            (&far, "http://ghcr.io/x", Err("https to http")),
            (&far, "HTTP://ghcr.io/x", Err("https to http")),
            (&far, "https://user:word@ghcr.io/x", Err("a user in it")),
            (
                &far,
                "https://ghcr.io@evil.example.com/x",
                Err("a user in it"),
            ),
            (&far, "ftp://ghcr.io/x", Err("neither http nor https")),
            (&far, "file:///etc/passwd", Err("")),
            (&far, "//evil.example.com/x", Err("")),
            (&far, "x/y", Err("")),
            (&far, "", Err("")),
            (&far, "/x y", Err("")),
        ] {
            match (beside(here, to), leads) {
                (Ok(is), Ok(wanted)) => assert_eq!(is.to_string(), wanted),
                (Err(why), Err(words)) => assert!(why.contains(words), "{to}: {why}"),
                (is, _) => panic!("{to}: {is:?}"),
            }
        }
    }

    #[test]
    fn what_a_registry_wants_is_read() {
        let bearer = |realm: &str, service: Option<&str>, scope: Option<&str>| Bearer {
            realm: realm.into(),
            service: service.map(Into::into),
            scope: scope.map(Into::into),
        };
        // As Docker's own, Amazon's and Google's say it, and what else the grammar allows.
        for (header, wanted) in [
            (
                r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:a/b:pull,push""#,
                Some(bearer(
                    "https://auth.docker.io/token",
                    Some("registry.docker.io"),
                    Some("repository:a/b:pull,push"),
                )),
            ),
            (
                r#"Bearer realm="https://public.ecr.aws/token/",service="public.ecr.aws",scope="aws""#,
                Some(bearer(
                    "https://public.ecr.aws/token/",
                    Some("public.ecr.aws"),
                    Some("aws"),
                )),
            ),
            (
                r#"bearer service=x, realm="y", error="invalid_token""#,
                Some(bearer("y", Some("x"), None)),
            ),
            (r#"Bearer service="x""#, None),
            (r#"Bearer realm="x"#, None),
            (r#"Basic realm="x""#, None),
            ("Bearer", None),
            ("", None),
        ] {
            assert_eq!(Bearer::read(header), wanted, "{header}");
        }
    }

    #[test]
    fn a_token_shows_nowhere() {
        let mut token = HeaderValue::from_static("Bearer secret");
        token.set_sensitive(true);
        assert!(!format!("{:?}", Token(token)).contains("secret"));
    }
}

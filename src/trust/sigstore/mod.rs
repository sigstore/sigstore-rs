//
// Copyright 2021 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Helper Structs to interact with the Sigstore TUF repository.
//!
//! The main interaction point is [`SigstoreTrustRoot`], which fetches Rekor's
//! public key and Fulcio's certificate.
//!
//! These can later be given to [`cosign::ClientBuilder`](crate::cosign::ClientBuilder)
//! to enable Fulcio and Rekor integrations.
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use futures_util::TryStreamExt;
use pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use sigstore_protobuf_specs::dev::sigstore::{
    common::v1::TimeRange,
    trustroot::v1::{
        CertificateAuthority, ClientTrustConfig, TransparencyLogInstance, TrustedRoot,
    },
};
use tokio_util::bytes::BytesMut;
use tough::TargetName;
use tracing::debug;

mod constants;
mod transport;

use crate::errors::{Result, SigstoreError};
pub use crate::trust::{ManualTrustRoot, TrustRoot};

/// Securely fetches Rekor public key and Fulcio certificates from Sigstore's TUF repository.
#[derive(Debug)]
pub struct SigstoreTrustRoot {
    trusted_root: TrustedRoot,
}

impl SigstoreTrustRoot {
    /// Constructs a new trust root from a [`tough::Repository`].
    async fn from_tough(
        repository: &tough::Repository,
        checkout_dir: Option<&Path>,
    ) -> Result<Self> {
        let trusted_root = {
            let data = Self::fetch_target(repository, checkout_dir, "trusted_root.json").await?;
            serde_json::from_slice(&data[..])?
        };

        Ok(Self { trusted_root })
    }

    /// Constructs a new trust root backed by the Sigstore Public Good Instance.
    pub async fn new(cache_dir: Option<&Path>) -> Result<Self> {
        Self::with_client(cache_dir, reqwest::Client::new()).await
    }

    /// Constructs a trust root for the Sigstore Public Good Instance using the
    /// supplied [`reqwest::Client`] to fetch TUF metadata and targets.
    ///
    /// Use this constructor to customize CA certificates, proxies, timeouts,
    /// or DNS resolution. For the default client, use [`Self::new`].
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// use sigstore::trust::sigstore::SigstoreTrustRoot;
    /// use std::time::Duration;
    ///
    /// let client = reqwest::Client::builder()
    ///     .timeout(Duration::from_secs(30))
    ///     .build()?;
    /// let trust_root = SigstoreTrustRoot::with_client(None, client).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn with_client(cache_dir: Option<&Path>, client: reqwest::Client) -> Result<Self> {
        // These are statically defined and should always parse correctly.
        let metadata_base = url::Url::parse(constants::SIGSTORE_METADATA_BASE)?;
        let target_base = url::Url::parse(constants::SIGSTORE_TARGET_BASE)?;

        let transport = transport::ReqwestTransport::new(client);

        let repository = tough::RepositoryLoader::new(
            &constants::static_resource("root.json").expect("Failed to fetch embedded TUF root!"),
            metadata_base,
            target_base,
        )
        .transport(transport)
        .expiration_enforcement(tough::ExpirationEnforcement::Safe)
        .load()
        .await
        .map_err(Box::new)?;

        Self::from_tough(&repository, cache_dir).await
    }

    /// Constructs a new trust root from a JSON object containing a
    /// [`TrustedRoot`](https://github.com/sigstore/protobuf-specs).
    ///
    /// # Warning
    ///
    /// This constructor does not perform any validation of the provided data.
    /// The caller must ensure that the data is trustworthy.
    /// Using untrusted data may lead to security vulnerabilities.
    pub fn from_trusted_root_json_unchecked(data: &[u8]) -> Result<Self> {
        let trusted_root: TrustedRoot = serde_json::from_slice(data)?;
        Ok(Self { trusted_root })
    }

    /// Constructs a `SigstoreTrustRoot` instance from a Sigstore client trust configuration file.
    ///
    /// Reads the specified PKI file, parses its JSON content into a `ClientTrustConfig`,
    /// and attempts to convert it into the SigstoreTrustRoot type. Returns an error if the file
    /// cannot be read, the JSON is malformed, or the conversion fails.
    ///
    /// # Arguments
    ///
    /// * `pki_file` - Path to the Sigstore PKI trust configuration file.
    ///
    /// # Errors
    ///
    /// Returns `SigstoreError::SigstoreBundleMalformedError` if the file cannot be read
    /// or parsed, or if the conversion fails.
    pub fn from_client_trust_config(pki_file: &PathBuf) -> Result<Self> {
        let json_bytes = fs::read(pki_file).map_err(|e| SigstoreError::IOErrorWithContext {
            context: format!("could not read Sigstore PKI file {}", pki_file.display()),
            source: e,
        })?;
        let client_trust_config: ClientTrustConfig = serde_json::from_slice(json_bytes.as_slice())
            .map_err(|e| {
                SigstoreError::SigstorePKIFileMalformedError(format!(
                    "could not parse trust config file {}: {:?}",
                    pki_file.display(),
                    e
                ))
            })?;
        client_trust_config.try_into()
    }

    async fn fetch_target<N>(
        repository: &tough::Repository,
        checkout_dir: Option<&Path>,
        name: N,
    ) -> Result<Vec<u8>>
    where
        N: TryInto<TargetName, Error = tough::error::Error>,
    {
        let name: TargetName = name.try_into().map_err(Box::new)?;
        let local_path = checkout_dir.as_ref().map(|d| d.join(name.raw()));

        let read_remote_target = || async {
            match repository.read_target(&name).await {
                Ok(Some(s)) => Ok(s.try_collect::<BytesMut>().await.map_err(Box::new)?),
                _ => Err(SigstoreError::TufTargetNotFoundError(name.raw().to_owned())),
            }
        };

        // First, try reading the target from disk cache.
        let data = if let Some(Ok(local_data)) = local_path.as_ref().map(std::fs::read) {
            debug!("{}: reading from disk cache", name.raw());
            local_data.to_vec()
        // Try reading the target embedded into the binary.
        } else if let Some(embedded_data) = constants::static_resource(name.raw()) {
            debug!("{}: reading from embedded resources", name.raw());
            embedded_data.to_vec()
        // If all else fails, read the data from the TUF repo.
        } else {
            match read_remote_target().await {
                Ok(remote_data) => {
                    debug!("{}: reading from remote", name.raw());
                    remote_data.to_vec()
                }
                _ => {
                    return Err(SigstoreError::TufTargetNotFoundError(name.raw().to_owned()));
                }
            }
        };

        // Get metadata (hash) of the target and update the disk copy if it doesn't match.
        let Some(target) = repository.targets().signed.targets.get(&name) else {
            return Err(SigstoreError::TufMetadataError(format!(
                "couldn't get metadata for {}",
                name.raw()
            )));
        };

        let data = if Sha256::digest(&data)[..] != target.hashes.sha256[..] {
            debug!("{}: out of date", name.raw());
            read_remote_target().await?.to_vec()
        } else {
            data
        };

        // Write our updated data back to the disk.
        if let Some(local_path) = local_path {
            std::fs::write(local_path, &data)?;
        }

        Ok(data)
    }

    #[inline]
    fn tlog_keys(tlogs: &[TransparencyLogInstance]) -> impl Iterator<Item = (String, &[u8])> {
        tlogs
            .iter()
            .filter(|tlog| {
                if let Some(public_key) = tlog.public_key.as_ref() {
                    is_timerange_valid(public_key.valid_for.as_ref(), false)
                } else {
                    false
                }
            })
            .filter_map(|tlog| {
                let key_id = tlog
                    .log_id
                    .as_ref()
                    .map(|log_id| hex::encode(log_id.key_id.as_slice()));
                let public_key_raw = tlog
                    .public_key
                    .as_ref()
                    .and_then(|pk| pk.raw_bytes.as_ref());
                match (key_id, public_key_raw) {
                    (Some(id), Some(key)) => Some((id, key.as_slice())),
                    _ => None,
                }
            })
    }

    #[inline]
    fn ca_keys(
        cas: &[CertificateAuthority],
        allow_expired: bool,
    ) -> impl Iterator<Item = &'_ [u8]> {
        cas.iter()
            .filter(move |ca| is_timerange_valid(ca.valid_for.as_ref(), allow_expired))
            .flat_map(|ca| ca.cert_chain.as_ref())
            .flat_map(|chain| chain.certificates.iter())
            .map(|cert| cert.raw_bytes.as_slice())
    }
}

impl TryFrom<ClientTrustConfig> for SigstoreTrustRoot {
    type Error = SigstoreError;

    fn try_from(value: ClientTrustConfig) -> Result<Self> {
        let trusted_root =
            value
                .trusted_root
                .ok_or(SigstoreError::SigstorePKIFileMalformedError(
                    "trusted_root field is missing".to_owned(),
                ))?;

        Ok(SigstoreTrustRoot { trusted_root })
    }
}

impl crate::trust::TrustRoot for SigstoreTrustRoot {
    /// Fetch Fulcio certificates from the given TUF repository or reuse
    /// the local cache if its contents are not outdated.
    ///
    /// The contents of the local cache are updated when they are outdated.
    fn fulcio_certs(&self) -> Result<Vec<CertificateDer<'_>>> {
        // Allow expired certificates: they may have been active when the
        // certificate was used to sign.
        let certs = Self::ca_keys(&self.trusted_root.certificate_authorities, true);
        let certs: Vec<_> = certs
            .map(|c| CertificateDer::from(c).into_owned())
            .collect();

        if certs.is_empty() {
            Err(SigstoreError::TufMetadataError(
                "Fulcio certificates not found".into(),
            ))
        } else {
            Ok(certs)
        }
    }

    /// Fetch Rekor public keys from the given TUF repository or reuse
    /// the local cache if it's not outdated.
    ///
    /// The contents of the local cache are updated when they are outdated.
    fn rekor_keys(&self) -> Result<BTreeMap<String, &[u8]>> {
        let keys: BTreeMap<String, &[u8]> = Self::tlog_keys(&self.trusted_root.tlogs).collect();

        Ok(keys)
    }

    /// Fetch CTFE public keys from the given TUF repository or reuse
    /// the local cache if it's not outdated.
    ///
    /// The contents of the local cache are updated when they are outdated.
    fn ctfe_keys(&self) -> Result<BTreeMap<String, &[u8]>> {
        let keys: BTreeMap<String, &[u8]> = Self::tlog_keys(&self.trusted_root.ctlogs).collect();

        if keys.is_empty() {
            Err(SigstoreError::TufMetadataError(
                "CTFE keys not found".into(),
            ))
        } else {
            Ok(keys)
        }
    }
}

/// Given a `range`, checks that the the current time is not before `start`. If
/// `allow_expired` is `false`, also checks that the current time is not after
/// `end`.
fn is_timerange_valid(range: Option<&TimeRange>, allow_expired: bool) -> bool {
    let now = jiff::Timestamp::now().as_second();

    let start = range.and_then(|r| r.start.as_ref()).map(|t| t.seconds);
    let end = range.and_then(|r| r.end.as_ref()).map(|t| t.seconds);

    match (start, end) {
        // If there was no validity period specified, the key is always valid.
        (None, _) => true,
        // Active: if the current time is before the starting period, we are not yet valid.
        (Some(start), _) if now < start => false,
        // If we want Expired keys, then we don't need to check the end.
        _ if allow_expired => true,
        // If there is no expiry date, the key is valid.
        (_, None) => true,
        // If we have an expiry date, check it.
        (_, Some(end)) => now <= end,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::{fixture, rstest};
    use std::fs;
    use std::io::prelude::*;
    use std::path::Path;
    use std::time::SystemTime;
    use tempfile::{NamedTempFile, TempDir};

    fn verify(root: &SigstoreTrustRoot, cache_dir: Option<&Path>) {
        if let Some(cache_dir) = cache_dir {
            assert!(
                cache_dir.join("trusted_root.json").exists(),
                "the trusted root was not cached"
            );
        }

        assert!(
            root.fulcio_certs().is_ok_and(|v| !v.is_empty()),
            "no Fulcio certs established"
        );
        assert!(
            root.rekor_keys().is_ok_and(|v| !v.is_empty()),
            "no Rekor keys established"
        );
        assert!(
            root.ctfe_keys().is_ok_and(|v| !v.is_empty()),
            "no CTFE keys established"
        );
    }

    #[fixture]
    fn cache_dir() -> TempDir {
        TempDir::new().expect("cannot create temp cache dir")
    }

    async fn trust_root(cache: Option<&Path>) -> SigstoreTrustRoot {
        SigstoreTrustRoot::new(cache)
            .await
            .expect("failed to construct SigstoreTrustRoot")
    }

    #[rstest]
    #[tokio::test]
    async fn trust_root_fetch(#[values(None, Some(cache_dir()))] cache: Option<TempDir>) {
        let cache = cache.as_ref().map(|t| t.path());
        let root = trust_root(cache).await;

        verify(&root, cache);
    }

    #[rstest]
    #[tokio::test]
    async fn trust_root_outdated(cache_dir: TempDir) {
        let trusted_root_path = cache_dir.path().join("trusted_root.json");
        let outdated_data = b"fake trusted root";
        fs::write(&trusted_root_path, outdated_data)
            .expect("failed to write to trusted root cache");

        let cache = Some(cache_dir.path());
        let root = trust_root(cache).await;
        verify(&root, cache);

        let data = fs::read(&trusted_root_path).expect("failed to read from trusted root cache");
        assert_ne!(data, outdated_data, "TUF cache was not properly updated");
    }

    #[tokio::test]
    async fn trust_root_with_client_uses_supplied_client() {
        use reqwest::dns::{Name, Resolve, Resolving};
        use std::sync::{Arc, OnceLock};

        #[derive(Default)]
        struct RecordingResolver {
            first_host: OnceLock<String>,
        }

        impl Resolve for RecordingResolver {
            fn resolve(&self, name: Name) -> Resolving {
                self.first_host.get_or_init(|| name.as_str().to_owned());
                Box::pin(async { Err("DNS disabled for this test".into()) })
            }
        }

        let resolver = Arc::new(RecordingResolver::default());
        let client = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(resolver.clone())
            .build()
            .expect("failed to build reqwest client");

        let err = SigstoreTrustRoot::with_client(None, client)
            .await
            .expect_err("the test resolver rejects all lookups");

        let metadata_base = url::Url::parse(constants::SIGSTORE_METADATA_BASE).unwrap();
        let host = resolver.first_host.get().expect("client was not used");
        assert_eq!(host, metadata_base.host_str().unwrap());
        assert!(matches!(err, SigstoreError::TufError(_)), "{err:?}");
    }

    #[test]
    fn test_is_timerange_valid() {
        fn range_from(start: i64, end: i64) -> TimeRange {
            let base = jiff::Timestamp::now();
            let start: SystemTime = (base + jiff::SignedDuration::from_secs(start))
                .try_into()
                .unwrap();
            let end: SystemTime = (base + jiff::SignedDuration::from_secs(end))
                .try_into()
                .unwrap();

            TimeRange {
                start: Some(start.into()),
                end: Some(end.into()),
            }
        }

        assert!(is_timerange_valid(None, true));
        assert!(is_timerange_valid(None, false));

        // Test lower bound conditions

        // Valid: 1 ago, 1 from now
        assert!(is_timerange_valid(Some(&range_from(-1, 1)), false));
        // Invalid: 1 from now, 1 from now
        assert!(!is_timerange_valid(Some(&range_from(1, 1)), false));

        // Test upper bound conditions

        // Invalid: 1 ago, 1 ago
        assert!(!is_timerange_valid(Some(&range_from(-1, -1)), false));
        // Valid: 1 ago, 1 ago
        assert!(is_timerange_valid(Some(&range_from(-1, -1)), true))
    }

    #[rstest]
    #[case::missing_file(None, Some("could not read Sigstore PKI file"))]
    #[case::missing_trusted_root_field(Some(ClientTrustConfig{
        media_type: "application/vnd.dev.sigstore.clienttrustconfig.v0.1+json".to_owned(),
        trusted_root: None,
        ..Default::default()
    }), Some("trusted_root field is missing"))]
    #[case::trusted_root_present(Some(ClientTrustConfig{
        media_type: "application/vnd.dev.sigstore.clienttrustconfig.v0.1+json".to_owned(),
        trusted_root: Some(TrustedRoot{
            media_type: "application/vnd.dev.sigstore.trustedroot.v0.2+json".to_owned(),
            ..Default::default()
        }),
        ..Default::default()
    }), None)]
    fn test_load_missing_trust_client_config(
        #[case] content: Option<ClientTrustConfig>,
        #[case] error: Option<&str>,
    ) {
        let mut trust_client_config_file =
            NamedTempFile::new().expect("failed to create temp file");

        if let Some(content) = content.as_ref() {
            trust_client_config_file
                .write_all(
                    serde_json::to_string(&content)
                        .expect("failed to serialize content")
                        .as_bytes(),
                )
                .expect("failed to write to temp file");
            trust_client_config_file
                .flush()
                .expect("failed to flush temp file");
        }
        let trust_client_config_file_path = if content.is_some() {
            trust_client_config_file.path().to_path_buf()
        } else {
            PathBuf::from("non_existent_file.json")
        };
        let trust_root =
            SigstoreTrustRoot::from_client_trust_config(&trust_client_config_file_path);

        if let Some(expected_msg) = error {
            let error = trust_root.expect_err("should fail");
            assert!(
                error.to_string().contains(expected_msg),
                "error message does not contain expected substring. Got: {}, expected to contain: {}",
                error,
                expected_msg
            );
            return;
        }
        assert_eq!(
            content
                .expect("expected content")
                .trusted_root
                .expect("missing trusted_root"),
            trust_root.expect("failed to parse file").trusted_root
        );
    }
}

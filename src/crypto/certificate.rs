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

use std::time::Duration;

use const_oid::db::rfc5912::ID_KP_CODE_SIGNING;
use thiserror::Error;
use x509_cert::{
    Certificate,
    der::DateTime,
    ext::pkix::{ExtendedKeyUsage, KeyUsage, SubjectAltName, constraints},
    time::Validity,
};

use crate::errors::{Result, SigstoreError};

/// Encodes certificate DER bytes as PEM.
///
/// Use this function with the original DER, and not `EncodePem::to_pem` on a decoded
/// [`Certificate`]: x509-cert does not re-encode every certificate byte for byte. For example, it
/// writes validity times before 2050 as UTCTime, also when the certificate uses GeneralizedTime.
/// The changed bytes do not match the issuer signature or the transparency log entry.
#[cfg(any(feature = "sign", feature = "verify"))]
pub(crate) fn der_to_pem(cert_der: &[u8]) -> x509_cert::der::Result<String> {
    use x509_cert::der::{pem, pem::PemLabel};

    Ok(pem::encode_string(
        Certificate::PEM_LABEL,
        pem::LineEnding::LF,
        cert_der,
    )?)
}

/// Ensure the given certificate can be trusted for verifying cosign
/// signatures.
///
/// The following checks are performed against the given certificate:
/// * The certificate has the right set of key usages
/// * The certificate cannot be used before the current time
pub(crate) fn is_trusted(certificate: &Certificate, integrated_time: i64) -> Result<()> {
    verify_key_usages(certificate)?;
    verify_has_san(certificate)?;
    verify_validity(certificate)?;
    verify_expiration(certificate, integrated_time)?;

    Ok(())
}

pub(crate) fn verify_key_usages(certificate: &Certificate) -> Result<()> {
    let (_, key_usage) = certificate
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .map_err(|_| SigstoreError::CertificateWithoutDigitalSignatureKeyUsage)?
        .ok_or(SigstoreError::CertificateWithoutDigitalSignatureKeyUsage)?;

    if !key_usage.digital_signature() {
        return Err(SigstoreError::CertificateWithoutDigitalSignatureKeyUsage);
    }

    let (_, key_ext_usage) = certificate
        .tbs_certificate()
        .get_extension::<ExtendedKeyUsage>()
        .map_err(|_| SigstoreError::CertificateWithoutCodeSigningKeyUsage)?
        .ok_or(SigstoreError::CertificateWithoutCodeSigningKeyUsage)?;

    // code signing
    if !key_ext_usage.0.contains(&ID_KP_CODE_SIGNING) {
        return Err(SigstoreError::CertificateWithoutCodeSigningKeyUsage);
    }

    Ok(())
}

pub(crate) fn verify_has_san(certificate: &Certificate) -> Result<()> {
    if certificate
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .map_err(|_| SigstoreError::CertificateWithoutSubjectAlternativeName)?
        .is_some()
    {
        Ok(())
    } else {
        Err(SigstoreError::CertificateWithoutSubjectAlternativeName)
    }
}

pub(crate) fn verify_validity(certificate: &Certificate) -> Result<()> {
    // Comment taken from cosign verification code:
    // THIS IS IMPORTANT: WE DO NOT CHECK TIMES HERE
    // THE CERTIFICATE IS TREATED AS TRUSTED FOREVER
    // WE CHECK THAT THE SIGNATURES WERE CREATED DURING THIS WINDOW
    let validity = certificate.tbs_certificate().validity();
    if std::time::SystemTime::now() < validity.not_before.to_system_time() {
        Err(SigstoreError::CertificateValidityError(
            validity.not_before.to_string(),
        ))
    } else {
        Ok(())
    }
}

/// Position of a Rekor integrated time relative to a certificate validity period.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum IntegratedTimePosition {
    /// Before `not_before`.
    Before,
    /// Between `not_before` and `not_after`, both included.
    Within,
    /// After `not_after`.
    After,
}

pub(crate) fn integrated_time_position(
    validity: &Validity,
    integrated_time: i64,
) -> IntegratedTimePosition {
    // `to_unix_duration()` is never negative, so a negative integrated time is
    // always before the validity period.
    let Ok(integrated_time) = u64::try_from(integrated_time) else {
        return IntegratedTimePosition::Before;
    };
    if integrated_time < validity.not_before.to_unix_duration().as_secs() {
        IntegratedTimePosition::Before
    } else if integrated_time > validity.not_after.to_unix_duration().as_secs() {
        IntegratedTimePosition::After
    } else {
        IntegratedTimePosition::Within
    }
}

/// Formats a Rekor integrated time like the x509 validity times, so that
/// messages can show both in the same format.
pub(crate) fn format_integrated_time(integrated_time: i64) -> String {
    u64::try_from(integrated_time)
        .ok()
        .and_then(|secs| DateTime::from_unix_duration(Duration::from_secs(secs)).ok())
        .map_or_else(|| integrated_time.to_string(), |dt| dt.to_string())
}

fn verify_expiration(certificate: &Certificate, integrated_time: i64) -> Result<()> {
    let validity = certificate.tbs_certificate().validity();
    match integrated_time_position(validity, integrated_time) {
        IntegratedTimePosition::Before => Err(
            SigstoreError::CertificateExpiredBeforeSignaturesSubmittedToRekor {
                integrated_time: format_integrated_time(integrated_time),
                not_before: validity.not_before.to_string(),
            },
        ),
        IntegratedTimePosition::After => Err(
            SigstoreError::CertificateIssuedAfterSignaturesSubmittedToRekor {
                integrated_time: format_integrated_time(integrated_time),
                not_after: validity.not_after.to_string(),
            },
        ),
        IntegratedTimePosition::Within => Ok(()),
    }
}

#[derive(Debug, Error)]
pub enum ExtensionErrorKind {
    #[error("certificate missing extension: {0}")]
    Missing(&'static str),

    #[error("certificate extension bit not asserted: {0}")]
    BitUnset(&'static str),

    #[error("certificate's {0} extension not marked as critical")]
    NotCritical(&'static str),
}

#[derive(Debug, Error)]
pub enum NotLeafErrorKind {
    #[error("certificate is a CA: CAs are not leaves")]
    IsCA,
}

#[derive(Debug, Error)]
pub enum NotCAErrorKind {
    #[error("certificate is not a CA: CAs must assert cA and keyCertSign")]
    NotCA,

    #[error("certificate is not a root CA")]
    NotRootCA,

    #[error("certificate in invalid state: cA={ca}, keyCertSign={key_cert_sign}")]
    Invalid { ca: bool, key_cert_sign: bool },
}

#[derive(Debug, Error)]
#[error(transparent)]
pub enum CertificateValidationError {
    #[error("only X509 V3 certificates are supported")]
    VersionUnsupported,

    #[error("malformed certificate")]
    Malformed(#[source] x509_cert::der::Error),

    NotLeaf(#[from] NotLeafErrorKind),

    NotCA(#[from] NotCAErrorKind),

    Extension(#[from] ExtensionErrorKind),
}

/// Check if the given certificate is a leaf in the context of the Sigstore profile.
///
/// * It is not a root or intermediate CA;
/// * It has `keyUsage.digitalSignature`
/// * It has `CODE_SIGNING` as an `ExtendedKeyUsage`.
///
/// This function does not evaluate the trustworthiness of the certificate.
pub(crate) fn is_leaf(
    certificate: &Certificate,
) -> core::result::Result<(), CertificateValidationError> {
    // NOTE(jl): following structure of sigstore-python over the slightly different handling found
    // in `verify_key_usages`.
    let tbs = certificate.tbs_certificate();

    // Only V3 certificates should appear in the context of Sigstore; earlier versions of X.509 lack
    // extensions and have ambiguous CA behavior.
    if tbs.version() != x509_cert::Version::V3 {
        Err(CertificateValidationError::VersionUnsupported)?;
    }

    if is_ca(certificate).is_ok() {
        Err(NotLeafErrorKind::IsCA)?;
    };

    let digital_signature = match tbs
        .get_extension::<KeyUsage>()
        .map_err(CertificateValidationError::Malformed)?
    {
        None => Err(ExtensionErrorKind::Missing("KeyUsage"))?,
        Some((_, key_usage)) => key_usage.digital_signature(),
    };

    if !digital_signature {
        Err(ExtensionErrorKind::BitUnset("KeyUsage.digitalSignature"))?;
    }

    // Finally, we check to make sure the leaf has an `ExtendedKeyUsages`
    // extension that includes a codesigning entitlement. Sigstore should
    // never issue a leaf that doesn't have this extended usage.

    let extended_key_usage = match tbs
        .get_extension::<ExtendedKeyUsage>()
        .map_err(CertificateValidationError::Malformed)?
    {
        None => Err(ExtensionErrorKind::Missing("ExtendedKeyUsage"))?,
        Some((_, extended_key_usage)) => extended_key_usage,
    };

    if !extended_key_usage.0.contains(&ID_KP_CODE_SIGNING) {
        Err(ExtensionErrorKind::BitUnset(
            "ExtendedKeyUsage.digitalSignature",
        ))?;
    }

    Ok(())
}

/// Checks if the given `certificate` is a CA certificate.
///
/// This does **not** indicate trustworthiness of the given `certificate`, only if it has the
/// appropriate interior state.
///
/// This function is **not** naively invertible: users **must** use the dedicated `is_leaf`
/// utility function to determine whether a particular leaf upholds Sigstore's invariants.
pub(crate) fn is_ca(
    certificate: &Certificate,
) -> core::result::Result<(), CertificateValidationError> {
    let tbs = certificate.tbs_certificate();

    // Only V3 certificates should appear in the context of Sigstore; earlier versions of X.509 lack
    // extensions and have ambiguous CA behavior.
    if tbs.version() != x509_cert::Version::V3 {
        return Err(CertificateValidationError::VersionUnsupported);
    }

    // Valid CA certificates must have the following set:
    //
    // - `BasicKeyUsage.keyCertSign`
    // - `BasicConstraints.ca`
    //
    // Any other combination of states is inconsistent and invalid, meaning
    // that we won't treat the certificate as neither a leaf nor a CA.

    let ca = match tbs
        .get_extension::<constraints::BasicConstraints>()
        .map_err(CertificateValidationError::Malformed)?
    {
        None => Err(ExtensionErrorKind::Missing("BasicConstraints"))?,
        Some((false, _)) => {
            // BasicConstraints must be marked as critical, per RFC 5280 4.2.1.9.
            Err(ExtensionErrorKind::NotCritical("BasicConstraints"))?
        }
        Some((true, v)) => v.ca,
    };

    let key_cert_sign = match tbs
        .get_extension::<KeyUsage>()
        .map_err(CertificateValidationError::Malformed)?
    {
        None => Err(ExtensionErrorKind::Missing("KeyUsage"))?,
        Some((_, v)) => v.key_cert_sign(),
    };

    // both states set, this is a CA.
    if ca && key_cert_sign {
        return Ok(());
    }

    if !(ca || key_cert_sign) {
        Err(NotCAErrorKind::NotCA)?;
    }

    // Anything else is an invalid state that should never occur.
    Err(NotCAErrorKind::Invalid { ca, key_cert_sign })?
}

/// Returns `True` if and only if the given `Certificate` indicates
/// that it's a root CA.
///
/// This is **not** a verification function, and it does not establish
/// the trustworthiness of the given certificate.
pub(crate) fn is_root_ca(
    certificate: &Certificate,
) -> core::result::Result<(), CertificateValidationError> {
    // NOTE(ww): This function is obnoxiously long to make the different
    // states explicit.

    let tbs = certificate.tbs_certificate();

    // Only V3 certificates should appear in the context of Sigstore; earlier versions of X.509 lack
    // extensions and have ambiguous CA behavior.
    if tbs.version() != x509_cert::Version::V3 {
        return Err(CertificateValidationError::VersionUnsupported);
    }

    // Non-CAs can't possibly be root CAs.
    is_ca(certificate)?;

    // A certificate that is its own issuer and signer is considered a root CA.
    if tbs.issuer() != tbs.subject() {
        Err(NotCAErrorKind::NotRootCA)?
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tests::*;

    use jiff::{SignedDuration, Timestamp};
    use rstest::rstest;
    use x509_cert::der::{Decode, asn1::GeneralizedTime};
    use x509_cert::time::Time;

    #[test]
    fn verify_cert_key_usages_success() -> anyhow::Result<()> {
        let ca_data = generate_certificate(None, CertGenerationOptions::default())?;

        let issued_cert = generate_certificate(Some(&ca_data), CertGenerationOptions::default())?;
        let issued_cert_pem = issued_cert.cert_pem.clone();
        let pem = pem::parse(issued_cert_pem)?;
        let cert = x509_cert::Certificate::from_der(pem.contents())?;
        assert!(verify_key_usages(&cert).is_ok());

        Ok(())
    }

    #[test]
    fn verify_cert_key_usages_failure_because_no_digital_signature() -> anyhow::Result<()> {
        let ca_data = generate_certificate(None, CertGenerationOptions::default())?;

        let issued_cert = generate_certificate(
            Some(&ca_data),
            CertGenerationOptions {
                digital_signature_key_usage: false,
                ..Default::default()
            },
        )?;
        let issued_cert_pem = issued_cert.cert_pem.clone();
        let pem = pem::parse(issued_cert_pem)?;
        let cert = x509_cert::Certificate::from_der(pem.contents())?;

        let err = verify_key_usages(&cert).expect_err("Was supposed to return an error");
        let found = matches!(
            err,
            SigstoreError::CertificateWithoutDigitalSignatureKeyUsage
        );
        assert!(found, "Didn't get expected error, got {:?} instead", err);

        Ok(())
    }

    #[test]
    fn verify_cert_key_usages_failure_when_only_non_signing_usage_set() -> anyhow::Result<()> {
        let key_pair = rcgen::KeyPair::generate()?;
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::NoCa;
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyEncipherment];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::CodeSigning];
        let issued_cert = params.self_signed(&key_pair)?;
        let cert = x509_cert::Certificate::from_der(issued_cert.der())?;

        let err = verify_key_usages(&cert).expect_err("Was supposed to return an error");
        let found = matches!(
            err,
            SigstoreError::CertificateWithoutDigitalSignatureKeyUsage
        );
        assert!(found, "Didn't get expected error, got {:?} instead", err);

        Ok(())
    }

    #[test]
    fn verify_cert_key_usages_failure_because_no_code_signing() -> anyhow::Result<()> {
        let ca_data = generate_certificate(None, CertGenerationOptions::default())?;

        let issued_cert = generate_certificate(
            Some(&ca_data),
            CertGenerationOptions {
                code_signing_extended_key_usage: false,
                ..Default::default()
            },
        )?;
        let issued_cert_pem = issued_cert.cert_pem.clone();
        let pem = pem::parse(issued_cert_pem)?;
        let cert = x509_cert::Certificate::from_der(pem.contents())?;

        let err = verify_key_usages(&cert).expect_err("Was supposed to return an error");
        let found = matches!(err, SigstoreError::CertificateWithoutCodeSigningKeyUsage);
        assert!(found, "Didn't get expected error, got {:?} instead", err);

        Ok(())
    }

    #[test]
    fn verify_cert_failure_because_no_san() -> anyhow::Result<()> {
        let ca_data = generate_certificate(None, CertGenerationOptions::default())?;

        let issued_cert = generate_certificate(
            Some(&ca_data),
            CertGenerationOptions {
                subject_email: None,
                subject_url: None,
                ..Default::default()
            },
        )?;
        let issued_cert_pem = issued_cert.cert_pem.clone();
        let pem = pem::parse(issued_cert_pem)?;
        let cert = x509_cert::Certificate::from_der(pem.contents())?;

        let error = verify_has_san(&cert).expect_err("Didn't get an error");
        let found = matches!(
            error,
            SigstoreError::CertificateWithoutSubjectAlternativeName
        );
        assert!(found, "Didn't get the expected error: {}", error);

        Ok(())
    }

    #[test]
    fn verify_cert_validity_success() -> anyhow::Result<()> {
        let ca_data = generate_certificate(None, CertGenerationOptions::default())?;

        let issued_cert = generate_certificate(Some(&ca_data), CertGenerationOptions::default())?;
        let issued_cert_pem = issued_cert.cert_pem.clone();
        let pem = pem::parse(issued_cert_pem)?;
        let cert = x509_cert::Certificate::from_der(pem.contents())?;

        assert!(verify_validity(&cert).is_ok());

        Ok(())
    }

    #[test]
    fn verify_cert_validity_failure() -> anyhow::Result<()> {
        let ca_data = generate_certificate(None, CertGenerationOptions::default())?;

        let issued_cert = generate_certificate(
            Some(&ca_data),
            CertGenerationOptions {
                not_before: Timestamp::now()
                    .checked_add(SignedDuration::from_hours(5 * 24))
                    .unwrap(),
                not_after: Timestamp::now()
                    .checked_add(SignedDuration::from_hours(6 * 24))
                    .unwrap(),
                ..Default::default()
            },
        )?;
        let issued_cert_pem = issued_cert.cert_pem.clone();
        let pem = pem::parse(issued_cert_pem)?;
        let cert = x509_cert::Certificate::from_der(pem.contents())?;

        let err = verify_validity(&cert).expect_err("Was expecting an error");
        let found = matches!(err, SigstoreError::CertificateValidityError(_));
        assert!(found, "Didn't get expected error, got {:?} instead", err);

        Ok(())
    }

    #[test]
    fn verify_cert_expiration_success() -> anyhow::Result<()> {
        let ca_data = generate_certificate(None, CertGenerationOptions::default())?;

        let integrated_time = Timestamp::now();

        let issued_cert = generate_certificate(
            Some(&ca_data),
            CertGenerationOptions {
                not_before: Timestamp::now()
                    .checked_sub(SignedDuration::from_hours(24))
                    .unwrap(),
                not_after: Timestamp::now()
                    .checked_add(SignedDuration::from_hours(24))
                    .unwrap(),
                ..Default::default()
            },
        )?;
        let issued_cert_pem = issued_cert.cert_pem.clone();
        let pem = pem::parse(issued_cert_pem)?;
        let cert = x509_cert::Certificate::from_der(pem.contents())?;

        assert!(verify_expiration(&cert, integrated_time.as_second(),).is_ok());

        Ok(())
    }

    #[test]
    fn verify_cert_expiration_failure() -> anyhow::Result<()> {
        let ca_data = generate_certificate(None, CertGenerationOptions::default())?;

        let integrated_time = Timestamp::now()
            .checked_add(SignedDuration::from_hours(5 * 24))
            .unwrap();

        let issued_cert = generate_certificate(
            Some(&ca_data),
            CertGenerationOptions {
                not_before: Timestamp::now()
                    .checked_sub(SignedDuration::from_hours(24))
                    .unwrap(),
                not_after: Timestamp::now()
                    .checked_add(SignedDuration::from_hours(24))
                    .unwrap(),
                ..Default::default()
            },
        )?;
        let issued_cert_pem = issued_cert.cert_pem.clone();
        let pem = pem::parse(issued_cert_pem)?;
        let cert = x509_cert::Certificate::from_der(pem.contents())?;

        let err = verify_expiration(&cert, integrated_time.as_second())
            .expect_err("Was expecting an error");
        let found = matches!(
            err,
            SigstoreError::CertificateIssuedAfterSignaturesSubmittedToRekor {
                integrated_time: _,
                not_after: _,
            }
        );
        assert!(found, "Didn't get expected error, got {:?} instead", err);

        Ok(())
    }

    fn validity_from_secs(not_before: u64, not_after: u64) -> Validity {
        let time = |secs| {
            Time::GeneralTime(
                GeneralizedTime::from_unix_duration(Duration::from_secs(secs)).unwrap(),
            )
        };
        Validity::new(time(not_before), time(not_after))
    }

    #[rstest]
    #[case::negative(i64::MIN, IntegratedTimePosition::Before)]
    #[case::before_not_before(999, IntegratedTimePosition::Before)]
    #[case::at_not_before(1000, IntegratedTimePosition::Within)]
    #[case::at_not_after(2000, IntegratedTimePosition::Within)]
    #[case::after_not_after(2001, IntegratedTimePosition::After)]
    #[case::max(i64::MAX, IntegratedTimePosition::After)]
    fn integrated_time_position_cases(
        #[case] integrated_time: i64,
        #[case] expected: IntegratedTimePosition,
    ) {
        let validity = validity_from_secs(1000, 2000);
        assert_eq!(
            integrated_time_position(&validity, integrated_time),
            expected
        );
    }

    #[rstest]
    #[case::epoch(0, "1970-01-01T00:00:00Z")]
    #[case::in_range(1_700_000_000, "2023-11-14T22:13:20Z")]
    #[case::negative(-1, "-1")]
    #[case::after_year_9999(i64::MAX, "9223372036854775807")]
    fn format_integrated_time_cases(#[case] integrated_time: i64, #[case] expected: &str) {
        assert_eq!(format_integrated_time(integrated_time), expected);
    }
}

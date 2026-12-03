# Changelog

## 0.8.1

- Validate required personal attributes and require an identity document number or a national ID number in the form.
- Require company legal name, legal country, and business number; validate optional LEIs against ISO 17442 format and checksum rules.
- Enforce the 31 UTF-8 byte attribute limit in the forms and submit whitespace-only optional attributes as empty.
- Clarify optional fields with placeholders for text inputs and labels for dropdowns and dates.
- Generate company names within the byte limit and personal first names conventionally associated with the generated sex.
- Add client-side validation and random-value regression tests. Backend validation is unchanged.

## 0.8.0

- Redesign the test identity form with Concordium branding, responsive layouts, and guidance on test identity issuance.

## 0.7.0

- Expand attribute form with support Company attributes.

## 0.6.1

- Namespace environment variable names for basic authentication.

## 0.6.0

- Add optional basic authentication.

## 0.5.6

- Changed the submitCredential url.

## 0.5.5

- Added improved error handling, so that the wallet can handle some of the errors

## 0.5.2

- Extend default ID doc expiry to 2030.

## 0.5.1

- Do not count existing requests without issued identities as duplicate.

## 0.5.0

- Reject requests on duplicate credential registration ID.

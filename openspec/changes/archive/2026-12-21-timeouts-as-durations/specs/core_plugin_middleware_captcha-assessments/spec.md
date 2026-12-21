## MODIFIED Requirements

### Requirement: Assessments POST uses the Cloud assessments URL and header API key
When the captcha provider is `recaptcha-enterprise` and a solver token is posted, the captcha challenge handler SHALL POST JSON to `https://recaptchaenterprise.googleapis.com/v1/projects/{project}/assessments` where `{project}` is the configured project id. The Cloud API key SHALL be sent as the `X-Goog-Api-Key` header. The handler MUST NOT put the API key in the query string and MUST NOT log the API key. The request SHALL use the captcha client's existing HTTP client and `captchaSiteverifyHTTPTimeout`. The plugin MUST NOT add a Google client library.

#### Scenario: Assessments URL includes the project id
- **WHEN** the provider is `recaptcha-enterprise` and a solver POST has a non-empty token
- **AND** the configured project id is `my-project`
- **THEN** the provider request URL is `https://recaptchaenterprise.googleapis.com/v1/projects/my-project/assessments`

#### Scenario: API key is the X-Goog-Api-Key header
- **WHEN** a solver POST reaches assessments
- **THEN** the request has header `X-Goog-Api-Key` equal to the configured Cloud API key
- **AND** the request URL has no `key` query parameter

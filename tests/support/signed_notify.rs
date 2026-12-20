use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use salvo::test::{RequestBuilder, TestClient};
use sha2::{Digest, Sha256};

pub struct SignedNotify<'a> {
    url: &'a str,
    idempotency_key: String,
}

pub fn authenticated_notify_request(url: &str) -> SignedNotify<'_> {
    SignedNotify {
        url,
        idempotency_key: "fixture".into(),
    }
}

impl SignedNotify<'_> {
    pub fn idempotency_key(mut self, value: &str) -> Self {
        self.idempotency_key = value.to_owned();
        self
    }

    pub fn json(self, value: &serde_json::Value) -> RequestBuilder {
        self.text(arkret_canonical::canonical_json_string(value).unwrap())
    }

    pub fn text(self, body: String) -> RequestBuilder {
        let key = SigningKey::from_bytes(&[1; 32]);
        let digest = format!(
            "sha-256=:{}:",
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body.as_bytes()))
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let nonce = arkret_signatures::http_signature::fresh_transport_nonce().unwrap();
        let parameters = format!(
            "(\"@method\" \"@target-uri\" \"@authority\" \"content-digest\" \"source-service-id\" \"destination-service-id\" \"idempotency-key\");created={now};expires={};nonce=\"{nonce}\";keyid=\"did:web:sync.example.com#push\";alg=\"ed25519\"",
            now + 300
        );
        let fields = [
            "\"@method\": POST".to_owned(),
            format!("\"@target-uri\": {}", self.url),
            "\"@authority\": 127.0.0.1".to_owned(),
            format!("\"content-digest\": {digest}"),
            "\"source-service-id\": ak:did_core:web:sync.example.com".to_owned(),
            "\"destination-service-id\": ak:did_core:web:push.example.com".to_owned(),
            format!("\"idempotency-key\": {}", self.idempotency_key),
            format!("\"@signature-params\": {parameters}"),
        ];
        let signature = key.sign(fields.join("\n").as_bytes());
        TestClient::post(self.url)
            .text(body)
            .add_header("content-type", "application/json", true)
            .add_header("idempotency-key", self.idempotency_key, true)
            .add_header(
                "source-service-id",
                "ak:did_core:web:sync.example.com",
                true,
            )
            .add_header(
                "destination-service-id",
                "ak:did_core:web:push.example.com",
                true,
            )
            .add_header("content-digest", digest, true)
            .add_header("signature-input", format!("sig1={parameters}"), true)
            .add_header(
                "signature",
                format!(
                    "sig1=:{}:",
                    base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())
                ),
                true,
            )
    }
}

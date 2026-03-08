/// Kafka producer module — only compiled when the `kafka` feature is enabled.
/// When Kafka is not available the code still compiles; the server simply skips
/// publishing alerts.

#[cfg(feature = "kafka")]
pub mod producer {
    use crate::error::AppError;
    use crate::models::Alert;
    use rdkafka::config::ClientConfig;
    use rdkafka::producer::{FutureProducer, FutureRecord};
    use std::time::Duration;

    pub struct KafkaProducer {
        producer: FutureProducer,
        topic:    String,
    }

    impl KafkaProducer {
        /// Create a new producer connected to `brokers`.
        pub fn new(brokers: &str, topic: &str) -> Result<Self, AppError> {
            let producer: FutureProducer = ClientConfig::new()
                .set("bootstrap.servers", brokers)
                .set("message.timeout.ms", "5000")
                .set("queue.buffering.max.ms", "0") // Low-latency mode
                .create()
                .map_err(|e| AppError::Kafka(e.to_string()))?;

            tracing::info!("Kafka producer connected to {} (topic: {})", brokers, topic);
            Ok(Self {
                producer,
                topic: topic.to_string(),
            })
        }

        /// Serialize and publish a single Alert to the configured topic.
        pub async fn send_alert(&self, alert: &Alert) -> Result<(), AppError> {
            let payload = serde_json::to_string(alert)
                .map_err(|e| AppError::Internal(e.to_string()))?;

            let key = alert.id.to_string();

            let record = FutureRecord::to(&self.topic)
                .payload(payload.as_str())
                .key(key.as_str());

            self.producer
                .send(record, Duration::from_secs(5))
                .await
                .map_err(|(e, _)| AppError::Kafka(format!("Failed to deliver message: {}", e)))?;

            tracing::debug!(
                "Alert published to Kafka: {} | {}",
                alert.alert_type,
                alert.id
            );
            Ok(())
        }

        /// Publish a batch of alerts.
        pub async fn send_alerts(&self, alerts: &[Alert]) -> Result<(), AppError> {
            for alert in alerts {
                self.send_alert(alert).await?;
            }
            Ok(())
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  Stub when Kafka feature is disabled
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(not(feature = "kafka"))]
pub mod producer {
    use crate::error::AppError;
    use crate::models::Alert;

    /// No-op producer when compiled without Kafka feature.
    pub struct KafkaProducer;

    impl KafkaProducer {
        pub fn new(_brokers: &str, _topic: &str) -> Result<Self, AppError> {
            tracing::warn!("RustGuard compiled without Kafka support. Alerts will not be streamed.");
            Ok(Self)
        }

        pub async fn send_alert(&self, _alert: &Alert) -> Result<(), AppError> {
            Ok(()) // silently no-op
        }

        pub async fn send_alerts(&self, _alerts: &[Alert]) -> Result<(), AppError> {
            Ok(())
        }
    }
}

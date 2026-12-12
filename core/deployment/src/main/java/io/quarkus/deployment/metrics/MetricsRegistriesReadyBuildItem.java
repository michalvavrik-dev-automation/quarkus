package io.quarkus.deployment.metrics;

import io.quarkus.builder.item.EmptyBuildItem;

/**
 * POC: marks that the metrics registries are configured at runtime init and meters record data.
 */
public final class MetricsRegistriesReadyBuildItem extends EmptyBuildItem {
}

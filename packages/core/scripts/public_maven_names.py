"""Writes ``src/sbombox_core/data/maven-public.txt.gz``: Java packages that anyone can see.

Run it before a release, with the core library installed:

    python packages/core/scripts/public_maven_names.py [extra-names.json]

It starts from the lists of versions (BOMs) that large projects publish and follows what those
packages need on Maven Central, and takes every name in Google's repository. A name is only ever
added because a public repository lists it.
"""

from __future__ import annotations

import gzip
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sbombox_core.enrich.client import RegistryClient
from sbombox_core.generate.poms import PomReader

OUT = Path(__file__).parents[1] / "src/sbombox_core/data/maven-public.txt.gz"
CENTRAL = "https://repo1.maven.org/maven2"
COPY = "https://maven-central.storage-download.googleapis.com/maven2"
GOOGLE = "https://dl.google.com/dl/android/maven2"
LISTS = """
org.springframework.boot:spring-boot-dependencies org.springframework.cloud:spring-cloud-dependencies
org.springframework.ai:spring-ai-bom com.azure.spring:spring-cloud-azure-dependencies io.quarkus.platform:quarkus-bom
io.quarkus.platform:quarkus-camel-bom io.micronaut.platform:micronaut-platform io.helidon:helidon-dependencies
io.dropwizard:dropwizard-dependencies org.wildfly.bom:wildfly-ee org.wildfly:wildfly-ee-galleon-pack
org.apache.camel:camel-bom org.apache.camel.springboot:camel-spring-boot-bom com.google.cloud:libraries-bom
com.google.cloud:google-cloud-bom com.google.firebase:firebase-admin software.amazon.awssdk:bom com.amazonaws:aws-java-sdk-bom
com.azure:azure-sdk-bom com.oracle.oci.sdk:oci-java-sdk-bom io.opentelemetry:opentelemetry-bom
io.opentelemetry.instrumentation:opentelemetry-instrumentation-bom-alpha io.netty:netty-bom io.vertx:vertx-stack-depchain
com.fasterxml.jackson:jackson-bom org.junit:junit-bom org.testcontainers:testcontainers-bom io.grpc:grpc-bom
com.google.protobuf:protobuf-bom org.jetbrains.kotlin:kotlin-bom org.jetbrains.kotlinx:kotlinx-coroutines-bom
org.jetbrains.kotlinx:kotlinx-serialization-bom io.ktor:ktor-bom io.insert-koin:koin-bom com.squareup.okhttp3:okhttp-bom
com.squareup.retrofit2:retrofit-bom com.squareup.wire:wire-bom io.coil-kt:coil-bom org.apache.logging.log4j:log4j-bom
org.eclipse.jetty:jetty-bom org.eclipse.jetty.ee10:jetty-ee10-bom org.glassfish.jersey:jersey-bom io.micrometer:micrometer-bom
io.zipkin.brave:brave-bom io.prometheus:prometheus-metrics-bom org.mockito:mockito-bom org.assertj:assertj-bom
io.projectreactor:reactor-bom io.r2dbc:r2dbc-bom dev.langchain4j:langchain4j-bom io.fabric8:kubernetes-client-bom
org.infinispan:infinispan-bom org.hibernate.orm:hibernate-platform org.apache.groovy:groovy-bom org.codehaus.groovy:groovy-bom
org.apache.poi:poi-ooxml org.apache.tika:tika-bom org.apache.tika:tika-parsers-standard-package org.apache.cxf:cxf-bom
org.apache.activemq:artemis-bom org.apache.activemq:activemq-bom org.apache.hadoop:hadoop-client org.apache.hadoop:hadoop-project
org.apache.spark:spark-parent_2.13 org.apache.flink:flink-parent org.apache.beam:beam-sdks-java-bom org.apache.kafka:kafka_2.13
org.apache.nifi:nifi-bom org.apache.nifi:nifi org.apache.druid:druid org.apache.hive:hive org.apache.hbase:hbase org.apache.pinot:pinot
org.apache.calcite:calcite-core org.apache.lucene:lucene-core org.apache.solr:solr-solrj org.apache.pulsar:pulsar-bom
org.apache.iceberg:iceberg-bom org.apache.parquet:parquet org.apache.arrow:arrow-bom org.apache.maven:maven
org.apache.maven.plugins:maven-plugins org.apache.jackrabbit:oak-parent org.apache.sling:sling org.apache.shiro:shiro-bom
org.apache.dubbo:dubbo-bom org.apache.shardingsphere:shardingsphere org.apache.skywalking:apm org.apache.zeppelin:zeppelin
org.apache.storm:storm org.apache.zookeeper:parent org.apache.curator:apache-curator org.apache.commons:commons-lang3
com.alibaba.cloud:spring-cloud-alibaba-dependencies com.baomidou:mybatis-plus-bom cn.hutool:hutool-bom
org.elasticsearch:elasticsearch org.opensearch:opensearch org.neo4j:neo4j-bom org.mongodb:mongodb-driver-bom
io.trino:trino-root io.prestosql:presto-root com.hazelcast:hazelcast-root org.keycloak:keycloak-parent io.debezium:debezium-parent
io.strimzi:strimzi org.jenkins-ci.main:jenkins-bom io.sentry:sentry-bom com.datadoghq:dd-trace-api com.vaadin:vaadin-bom
org.primefaces:primefaces com.graphql-java-kickstart:graphql-spring-boot-dependencies com.netflix.graphql.dgs:graphql-dgs-platform-dependencies
org.jdbi:jdbi3-bom org.jooq:jooq org.flywaydb:flyway-core org.liquibase:liquibase-core org.eclipse.jgit:org.eclipse.jgit-parent
org.scala-lang:scala-library com.typesafe.akka:akka-bom_2.13 org.apache.pekko:pekko-bom_2.13 org.typelevel:cats-effect_3 org.http4s:http4s-dsl_3
dev.zio:zio_3 com.typesafe.play:play_2.13 org.playframework:play_3 com.lihaoyi:cask_3 org.clojure:clojure ring:ring
com.fasterxml.jackson.jr:jackson-jr-bom com.google.guava:guava com.google.guava:guava-bom com.google.dagger:dagger com.google.inject:guice-bom
com.google.auto:auto-parent com.google.api:gax-bom com.google.http-client:google-http-client-bom com.google.oauth-client:google-oauth-client-bom
org.bouncycastle:bc-jdk18on-bom org.ow2.asm:asm-bom org.immutables:bom org.mapstruct:mapstruct org.projectlombok:lombok
io.swagger.core.v3:swagger-project org.springdoc:springdoc-openapi io.rest-assured:rest-assured-bom io.cucumber:cucumber-bom
org.seleniumhq.selenium:selenium-bom org.robolectric:robolectric io.kotest:kotest-bom org.jetbrains.exposed:exposed-bom
org.jetbrains.compose:compose-gradle-plugin org.gradle:gradle-tooling-api com.facebook.react:react-android com.facebook.fresco:fresco
org.bytedeco:javacpp-platform org.deeplearning4j:deeplearning4j-parent ai.djl:bom org.tensorflow:tensorflow-core-platform
org.lwjgl:lwjgl-bom com.badlogicgames.gdx:gdx org.openjfx:javafx org.osgi:osgi.core biz.aQute.bnd:biz.aQute.bnd
com.nimbusds:oauth2-oidc-sdk org.pac4j:pac4j-parent com.auth0:java-jwt io.jsonwebtoken:jjwt-root com.stripe:stripe-java com.twilio.sdk:twilio
net.snowflake:snowflake-jdbc com.clickhouse:clickhouse-java com.datastax.oss:java-driver-bom redis.clients:jedis io.lettuce:lettuce-core
org.redisson:redisson-parent io.nats:jnats com.rabbitmq:amqp-client org.postgresql:postgresql com.mysql:mysql-connector-j org.xerial:sqlite-jdbc
com.microsoft.sqlserver:mssql-jdbc org.mariadb.jdbc:mariadb-java-client com.h2database:h2 com.zaxxer:HikariCP org.quartz-scheduler:quartz
""".split()
PLAIN = re.compile(r"[A-Za-z0-9_][\w.-]*")


def _text(url: str) -> str:
    with urllib.request.urlopen(url, timeout=60) as answer:
        return answer.read().decode()


def _google() -> list[tuple[str, str]]:
    groups = [node.tag for node in ET.fromstring(_text(f"{GOOGLE}/master-index.xml"))]

    def names(group: str) -> list[tuple[str, str]]:
        try:
            return [(group, n.tag) for n in ET.fromstring(_text(f"{GOOGLE}/{group.replace('.', '/')}/group-index.xml"))]
        except (OSError, ET.ParseError):
            return []

    with ThreadPoolExecutor(12) as pool:
        return [pair for found in pool.map(names, groups) for pair in found]


def _with_lists_of_versions(found: set[tuple[str, str]]) -> set[tuple[str, str]]:
    """The names, and those of the lists of versions (BOMs) that the same publishers have on Maven Central."""
    groups: dict[str, set[str]] = defaultdict(set)
    for group, artifact in found:
        groups[group].add(artifact)
    wanted = set()
    for group, names in groups.items():
        last = group.split(".")[-2:]
        stems = {last[-1], "-".join(last), *(n.split("-")[0] for n in names), *("-".join(n.split("-")[:2]) for n in names)}
        wanted |= {(group, "bom"), (group, f"{last[-1]}-dependencies"), *((group, f"{stem}-bom") for stem in stems)}
    wanted -= found

    def exists(package: tuple[str, str]) -> bool:
        try:
            return "<version>" in _text(f"{COPY}/{package[0].replace('.', '/')}/{package[1]}/maven-metadata.xml")
        except OSError:
            return False

    with ThreadPoolExecutor(48) as pool:
        lists = {package for package, there in zip(sorted(wanted), pool.map(exists, sorted(wanted)), strict=True) if there}
    print(f"lists of versions: {len(lists)} of {len(wanted)} looked for", flush=True)
    return found | lists


def main() -> None:
    found: set[tuple[str, str]] = set(_google())
    print(f"Google: {len(found)}", flush=True)
    for given in sys.argv[1:]:
        found |= {tuple(name.split(":")) for name in json.loads(Path(given).read_text())}  # type: ignore[misc]
    with RegistryClient(None) as client, ThreadPoolExecutor(16) as pool:
        poms = PomReader(client=client)
        seen: set[tuple[str, str]] = set(found)

        def needs(package: tuple[str, str, str]) -> tuple[tuple[str, str, str], set[tuple[str, str, str]] | None]:
            pom = poms.pom(*package)
            if pom is None:
                return package, None
            listed = [*pom.managed.values(), *pom.dependencies]
            return package, {(d.group, d.name, d.version) for d in listed if d.version and "$" not in f"{d.group}{d.name}{d.version}" and not re.search(r"[\[\](),]", d.version)}

        def newest(name: str) -> tuple[str, str, str] | None:
            group, artifact = name.split(":")
            try:
                root = ET.fromstring(_text(f"{CENTRAL}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml"))
            except (OSError, ET.ParseError):
                print("no", name, flush=True)
                return None
            versions = [v.text or "" for v in root.iterfind("versioning/versions/version")]
            steady = [v for v in versions if not re.search(r"(?i)alpha|beta|rc|-m\d|snapshot|preview", v)] or versions
            return (group, artifact, steady[-1]) if steady else None

        waiting = {n for n in pool.map(newest, dict.fromkeys(LISTS)) if n}
        for step in range(5):
            again: set[tuple[str, str, str]] = set()
            for package, listed in pool.map(needs, sorted(waiting)):
                if listed is None:  # not on Maven Central, so not known to be public
                    continue
                found.add(package[:2])
                again |= {p for p in listed if p[:2] not in seen}
            waiting = {p[:2]: p for p in again}.values()  # type: ignore[assignment]
            seen |= {p[:2] for p in waiting}
            print(f"step {step}: {len(found)} names, {len(waiting)} to read", flush=True)
            _write(found)
            if not waiting:
                break
    _write(_with_lists_of_versions(found))


def _write(found: set[tuple[str, str]]) -> None:
    groups: dict[str, list[str]] = defaultdict(list)
    for group, artifact in found:
        if PLAIN.fullmatch(group) and PLAIN.fullmatch(artifact):
            groups[group].append(artifact)
    text = "".join(f"{group} {' '.join(sorted(names))}\n" for group, names in sorted(groups.items()))
    OUT.write_bytes(gzip.compress(text.encode(), 9, mtime=0))
    print(f"{OUT.name}: {OUT.stat().st_size:,} bytes", flush=True)


if __name__ == "__main__":
    main()

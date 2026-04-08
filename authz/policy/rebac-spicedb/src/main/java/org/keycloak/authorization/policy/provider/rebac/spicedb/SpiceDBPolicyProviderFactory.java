/*
 * Copyright 2024 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.keycloak.authorization.policy.provider.rebac.spicedb;

import org.keycloak.Config;
import org.keycloak.authorization.policy.provider.rebac.AbstractReBACPolicyProviderFactory;
import org.keycloak.authorization.policy.provider.rebac.ReBACClient;

/**
 * Policy provider factory for SpiceDB-backed ReBAC policies.
 *
 * <p>Configuration via Keycloak CLI:
 * <pre>
 * --spi-policy-rebac-spicedb-target=spicedb:50051
 * --spi-policy-rebac-spicedb-token=&lt;preshared-key&gt;
 * --spi-policy-rebac-spicedb-tls-enabled=true
 * --spi-policy-rebac-spicedb-tls-cert-path=/path/to/cert.pem
 * --spi-policy-rebac-spicedb-deadline-ms=5000
 * </pre>
 */
public class SpiceDBPolicyProviderFactory extends AbstractReBACPolicyProviderFactory {

    public static final String ID = "rebac-spicedb";

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public String getName() {
        return "ReBAC (SpiceDB)";
    }

    @Override
    protected ReBACClient createClient(Config.Scope config) {
        String target = config.get("target", "localhost:50051");
        String token = config.get("token", "");
        boolean tlsEnabled = config.getBoolean("tls-enabled", false);
        String tlsCertPath = config.get("tls-cert-path");
        long deadlineMs = config.getLong("deadline-ms", 5000L);
        return new SpiceDBReBACClient(target, token, tlsEnabled, tlsCertPath, deadlineMs);
    }
}

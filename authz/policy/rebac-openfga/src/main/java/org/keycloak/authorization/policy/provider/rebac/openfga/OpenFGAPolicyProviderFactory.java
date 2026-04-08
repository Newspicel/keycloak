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
package org.keycloak.authorization.policy.provider.rebac.openfga;

import org.keycloak.Config;
import org.keycloak.authorization.policy.provider.rebac.AbstractReBACPolicyProviderFactory;
import org.keycloak.authorization.policy.provider.rebac.ReBACClient;

/**
 * Policy provider factory for OpenFGA-backed ReBAC policies.
 *
 * <p>Configuration via Keycloak CLI:
 * <pre>
 * --spi-policy-rebac-openfga-api-url=http://openfga:8080
 * --spi-policy-rebac-openfga-store-id=&lt;store-id&gt;
 * --spi-policy-rebac-openfga-authorization-model-id=&lt;model-id&gt;
 * --spi-policy-rebac-openfga-api-token=&lt;token&gt;
 * </pre>
 */
public class OpenFGAPolicyProviderFactory extends AbstractReBACPolicyProviderFactory {

    public static final String ID = "rebac-openfga";

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public String getName() {
        return "ReBAC (OpenFGA)";
    }

    @Override
    protected ReBACClient createClient(Config.Scope config) {
        String apiUrl = config.get("api-url", "http://localhost:8080");
        String storeId = config.get("store-id");
        String authorizationModelId = config.get("authorization-model-id");
        String apiToken = config.get("api-token");
        return new OpenFGAReBACClient(apiUrl, storeId, authorizationModelId, apiToken);
    }
}

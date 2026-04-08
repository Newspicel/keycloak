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

import org.keycloak.authorization.policy.provider.rebac.CheckRequest;
import org.keycloak.authorization.policy.provider.rebac.ReBACClient;
import org.keycloak.authorization.policy.provider.rebac.ReBACException;

import dev.openfga.sdk.api.client.OpenFgaClient;
import dev.openfga.sdk.api.client.model.ClientCheckRequest;
import dev.openfga.sdk.api.configuration.ApiToken;
import dev.openfga.sdk.api.configuration.ClientConfiguration;
import dev.openfga.sdk.api.configuration.Credentials;

/**
 * {@link ReBACClient} implementation backed by OpenFGA via the official Java SDK.
 */
public class OpenFGAReBACClient implements ReBACClient {

    private final OpenFgaClient fgaClient;

    public OpenFGAReBACClient(String apiUrl, String storeId, String authorizationModelId, String apiToken) {
        try {
            ClientConfiguration config = new ClientConfiguration()
                    .apiUrl(apiUrl)
                    .storeId(storeId)
                    .authorizationModelId(authorizationModelId);

            if (apiToken != null && !apiToken.isEmpty()) {
                config.credentials(new Credentials(new ApiToken(apiToken)));
            }

            this.fgaClient = new OpenFgaClient(config);
        } catch (Exception e) {
            throw new ReBACException("Failed to initialize OpenFGA client", e, false);
        }
    }

    @Override
    public boolean check(CheckRequest request) throws ReBACException {
        try {
            ClientCheckRequest checkRequest = new ClientCheckRequest()
                    .user(request.getSubjectType() + ":" + request.getSubjectId())
                    .relation(request.getRelation())
                    ._object(request.getObjectType() + ":" + request.getObjectId());

            var response = fgaClient.check(checkRequest).get();
            return Boolean.TRUE.equals(response.getAllowed());
        } catch (Exception e) {
            throw new ReBACException("OpenFGA check failed: " + e.getMessage(), e, true);
        }
    }

    @Override
    public void validateConnection() throws ReBACException {
        try {
            fgaClient.readAuthorizationModels().get();
        } catch (Exception e) {
            throw new ReBACException("OpenFGA connection validation failed: " + e.getMessage(), e, false);
        }
    }

    @Override
    public void close() {
        // OpenFGA SDK client does not require explicit close
    }
}

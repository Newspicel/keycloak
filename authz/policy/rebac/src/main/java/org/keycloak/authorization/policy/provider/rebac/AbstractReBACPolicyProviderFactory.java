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
package org.keycloak.authorization.policy.provider.rebac;

import java.util.HashMap;
import java.util.Map;

import org.keycloak.Config;
import org.keycloak.authorization.AuthorizationProvider;
import org.keycloak.authorization.model.Policy;
import org.keycloak.authorization.policy.provider.PolicyProvider;
import org.keycloak.authorization.policy.provider.PolicyProviderFactory;
import org.keycloak.common.Profile;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.EnvironmentDependentProviderFactory;
import org.keycloak.representations.idm.authorization.PolicyRepresentation;
import org.keycloak.representations.idm.authorization.ReBACPolicyRepresentation;

/**
 * Abstract factory for ReBAC policy providers. Concrete subclasses provide the
 * {@link ReBACClient} implementation for a specific backend (OpenFGA, SpiceDB, etc.).
 */
public abstract class AbstractReBACPolicyProviderFactory
        implements PolicyProviderFactory<ReBACPolicyRepresentation>, EnvironmentDependentProviderFactory {

    private static final String CONFIG_OBJECT_TYPE = "objectType";
    private static final String CONFIG_OBJECT_ID = "objectId";
    private static final String CONFIG_RELATION = "relation";
    private static final String CONFIG_SUBJECT_TYPE = "subjectType";
    private static final String CONFIG_SUBJECT_ID = "subjectId";
    private static final String CONFIG_SUBJECT_RELATION = "subjectRelation";

    private ReBACClient client;
    private AbstractReBACPolicyProvider provider;

    /**
     * Creates a {@link ReBACClient} for the specific backend using the given configuration scope.
     */
    protected abstract ReBACClient createClient(Config.Scope config);

    @Override
    public String getGroup() {
        return "Identity Based";
    }

    @Override
    public PolicyProvider create(AuthorizationProvider authorization) {
        return provider;
    }

    @Override
    public PolicyProvider create(KeycloakSession session) {
        return provider;
    }

    @Override
    public ReBACPolicyRepresentation toRepresentation(Policy policy, AuthorizationProvider authorization) {
        ReBACPolicyRepresentation representation = new ReBACPolicyRepresentation();
        Map<String, String> config = policy.getConfig();
        representation.setObjectType(config.get(CONFIG_OBJECT_TYPE));
        representation.setObjectId(config.get(CONFIG_OBJECT_ID));
        representation.setRelation(config.get(CONFIG_RELATION));
        representation.setSubjectType(config.get(CONFIG_SUBJECT_TYPE));
        representation.setSubjectId(config.get(CONFIG_SUBJECT_ID));
        representation.setSubjectRelation(config.get(CONFIG_SUBJECT_RELATION));
        return representation;
    }

    @Override
    public Class<ReBACPolicyRepresentation> getRepresentationType() {
        return ReBACPolicyRepresentation.class;
    }

    @Override
    public void onCreate(Policy policy, ReBACPolicyRepresentation representation,
            AuthorizationProvider authorization) {
        updateConfig(policy, representation);
    }

    @Override
    public void onUpdate(Policy policy, ReBACPolicyRepresentation representation,
            AuthorizationProvider authorization) {
        updateConfig(policy, representation);
    }

    @Override
    public void onImport(Policy policy, PolicyRepresentation representation,
            AuthorizationProvider authorization) {
        Map<String, String> config = representation.getConfig();
        if (config != null) {
            putIfPresent(policy, CONFIG_OBJECT_TYPE, config.get(CONFIG_OBJECT_TYPE));
            putIfPresent(policy, CONFIG_OBJECT_ID, config.get(CONFIG_OBJECT_ID));
            putIfPresent(policy, CONFIG_RELATION, config.get(CONFIG_RELATION));
            putIfPresent(policy, CONFIG_SUBJECT_TYPE, config.get(CONFIG_SUBJECT_TYPE));
            putIfPresent(policy, CONFIG_SUBJECT_ID, config.get(CONFIG_SUBJECT_ID));
            putIfPresent(policy, CONFIG_SUBJECT_RELATION, config.get(CONFIG_SUBJECT_RELATION));
        }
    }

    @Override
    public void onExport(Policy policy, PolicyRepresentation representation,
            AuthorizationProvider authorizationProvider) {
        Map<String, String> config = new HashMap<>();
        Map<String, String> policyConfig = policy.getConfig();
        copyIfPresent(policyConfig, config, CONFIG_OBJECT_TYPE);
        copyIfPresent(policyConfig, config, CONFIG_OBJECT_ID);
        copyIfPresent(policyConfig, config, CONFIG_RELATION);
        copyIfPresent(policyConfig, config, CONFIG_SUBJECT_TYPE);
        copyIfPresent(policyConfig, config, CONFIG_SUBJECT_ID);
        copyIfPresent(policyConfig, config, CONFIG_SUBJECT_RELATION);
        representation.setConfig(config);
    }

    @Override
    public void init(Config.Scope config) {
        try {
            this.client = createClient(config);
            this.provider = new AbstractReBACPolicyProvider(client, this::toRepresentation);
        } catch (Exception e) {
            // Client creation may fail if the backend is not configured.
            // The provider will remain null and create() will return a no-op provider.
        }
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
        if (client != null) {
            try {
                client.close();
            } catch (Exception e) {
                // ignore
            }
        }
    }

    @Override
    public boolean isSupported(Config.Scope config) {
        return Profile.isFeatureEnabled(Profile.Feature.REBAC_POLICY);
    }

    private void updateConfig(Policy policy, ReBACPolicyRepresentation representation) {
        putIfPresent(policy, CONFIG_OBJECT_TYPE, representation.getObjectType());
        putIfPresent(policy, CONFIG_OBJECT_ID, representation.getObjectId());
        putIfPresent(policy, CONFIG_RELATION, representation.getRelation());
        putIfPresent(policy, CONFIG_SUBJECT_TYPE, representation.getSubjectType());
        putIfPresent(policy, CONFIG_SUBJECT_ID, representation.getSubjectId());
        putIfPresent(policy, CONFIG_SUBJECT_RELATION, representation.getSubjectRelation());
    }

    private static void putIfPresent(Policy policy, String key, String value) {
        if (value != null) {
            policy.putConfig(key, value);
        }
    }

    private static void copyIfPresent(Map<String, String> source, Map<String, String> target, String key) {
        String value = source.get(key);
        if (value != null) {
            target.put(key, value);
        }
    }
}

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
package org.keycloak.testsuite.authz.admin;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import jakarta.ws.rs.core.Response;

import org.keycloak.admin.client.resource.ClientResource;
import org.keycloak.admin.client.resource.ClientsResource;
import org.keycloak.admin.client.resource.PoliciesResource;
import org.keycloak.admin.client.resource.PolicyResource;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.authorization.Logic;
import org.keycloak.representations.idm.authorization.PolicyRepresentation;
import org.keycloak.testsuite.AbstractKeycloakTest;
import org.keycloak.testsuite.ProfileAssume;
import org.keycloak.testsuite.arquillian.annotation.EnableFeature;
import org.keycloak.testsuite.util.ClientBuilder;
import org.keycloak.testsuite.util.RealmBuilder;
import org.keycloak.testsuite.util.UserBuilder;

import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import static org.keycloak.common.Profile.Feature.AUTHORIZATION;
import static org.keycloak.common.Profile.Feature.REBAC_POLICY;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

/**
 * Integration tests for ReBAC policy provider CRUD operations via the admin REST API.
 * These tests verify that ReBAC policies can be created, read, updated, and deleted
 * through the standard policy management API.
 *
 * Note: These tests do not require an actual OpenFGA or SpiceDB backend because
 * they only test policy management (CRUD), not policy evaluation.
 */
@EnableFeature(REBAC_POLICY)
public class ReBACPolicyManagementTest extends AbstractKeycloakTest {

    @BeforeClass
    public static void enabled() {
        ProfileAssume.assumeFeatureEnabled(AUTHORIZATION);
    }

    @Override
    public void addTestRealms(List<RealmRepresentation> testRealms) {
        testRealms.add(RealmBuilder.create().name("authz-test")
                .user(UserBuilder.create().username("admin").password("password"))
                .client(ClientBuilder.create().clientId("resource-server-test")
                        .secret("secret")
                        .authorizationServicesEnabled(true)
                        .redirectUris("http://localhost/resource-server-test")
                        .defaultRoles("uma_protection")
                        .directAccessGrants())
                .build());
    }

    @Test
    public void testCreateOpenFGAPolicy() {
        PolicyRepresentation policy = createReBACPolicy("rebac-openfga",
                "Test OpenFGA Policy",
                "document", "{resource.id}", "viewer", "user", "{identity.id}", null);

        assertNotNull(policy.getId());
        assertEquals("rebac-openfga", policy.getType());
        assertEquals("Test OpenFGA Policy", policy.getName());

        Map<String, String> config = policy.getConfig();
        assertEquals("document", config.get("objectType"));
        assertEquals("{resource.id}", config.get("objectId"));
        assertEquals("viewer", config.get("relation"));
        assertEquals("user", config.get("subjectType"));
        assertEquals("{identity.id}", config.get("subjectId"));
    }

    @Test
    public void testCreateSpiceDBPolicy() {
        PolicyRepresentation policy = createReBACPolicy("rebac-spicedb",
                "Test SpiceDB Policy",
                "folder", "folder-123", "editor", "group", "engineering", "member");

        assertNotNull(policy.getId());
        assertEquals("rebac-spicedb", policy.getType());
        assertEquals("Test SpiceDB Policy", policy.getName());

        Map<String, String> config = policy.getConfig();
        assertEquals("folder", config.get("objectType"));
        assertEquals("folder-123", config.get("objectId"));
        assertEquals("editor", config.get("relation"));
        assertEquals("group", config.get("subjectType"));
        assertEquals("engineering", config.get("subjectId"));
        assertEquals("member", config.get("subjectRelation"));
    }

    @Test
    public void testUpdateReBACPolicy() {
        PolicyRepresentation policy = createReBACPolicy("rebac-openfga",
                "Policy To Update",
                "document", "doc-1", "viewer", "user", "user-1", null);

        String policyId = policy.getId();

        // Update the policy
        policy.getConfig().put("relation", "editor");
        policy.getConfig().put("objectId", "doc-2");
        policy.setDescription("Updated description");

        PoliciesResource policies = getClientResource().authorization().policies();
        policies.policy(policyId).update(policy);

        // Read back and verify
        PolicyRepresentation updated = policies.policy(policyId).toRepresentation();
        assertEquals("Updated description", updated.getDescription());
        assertEquals("editor", updated.getConfig().get("relation"));
        assertEquals("doc-2", updated.getConfig().get("objectId"));
    }

    @Test
    public void testDeleteReBACPolicy() {
        PolicyRepresentation policy = createReBACPolicy("rebac-openfga",
                "Policy To Delete",
                "document", "doc-1", "viewer", "user", "user-1", null);

        String policyId = policy.getId();

        PoliciesResource policies = getClientResource().authorization().policies();
        policies.policy(policyId).remove();

        // Verify deletion
        try (Response response = policies.findById(policyId)) {
            assertEquals(Response.Status.NOT_FOUND.getStatusCode(), response.getStatus());
        } catch (jakarta.ws.rs.NotFoundException expected) {
            // expected
        }
    }

    @Test
    public void testCreateReBACPolicyWithAllPlaceholders() {
        PolicyRepresentation policy = createReBACPolicy("rebac-openfga",
                "Placeholder Policy",
                "{resource.type}", "{resource.id}", "viewer", "user", "{identity.id}", null);

        Map<String, String> config = policy.getConfig();
        assertEquals("{resource.type}", config.get("objectType"));
        assertEquals("{resource.id}", config.get("objectId"));
        assertEquals("{identity.id}", config.get("subjectId"));
    }

    @Test
    public void testCreateReBACPolicyWithNegativeLogic() {
        PolicyRepresentation newPolicy = new PolicyRepresentation();
        newPolicy.setName("Negative ReBAC Policy");
        newPolicy.setType("rebac-openfga");
        newPolicy.setLogic(Logic.NEGATIVE);

        Map<String, String> config = new HashMap<>();
        config.put("objectType", "document");
        config.put("objectId", "doc-1");
        config.put("relation", "viewer");
        config.put("subjectType", "user");
        config.put("subjectId", "{identity.id}");
        newPolicy.setConfig(config);

        PoliciesResource policies = getClientResource().authorization().policies();
        try (Response response = policies.create(newPolicy)) {
            assertEquals(Response.Status.CREATED.getStatusCode(), response.getStatus());
            PolicyRepresentation created = response.readEntity(PolicyRepresentation.class);
            assertNotNull(created.getId());

            PolicyRepresentation stored = policies.policy(created.getId()).toRepresentation();
            assertEquals(Logic.NEGATIVE, stored.getLogic());
        }
    }

    // --- helpers ---

    private PolicyRepresentation createReBACPolicy(String type, String name,
            String objectType, String objectId, String relation,
            String subjectType, String subjectId, String subjectRelation) {

        PolicyRepresentation newPolicy = new PolicyRepresentation();
        newPolicy.setName(name);
        newPolicy.setType(type);

        Map<String, String> config = new HashMap<>();
        config.put("objectType", objectType);
        config.put("objectId", objectId);
        config.put("relation", relation);
        config.put("subjectType", subjectType);
        config.put("subjectId", subjectId);
        if (subjectRelation != null) {
            config.put("subjectRelation", subjectRelation);
        }
        newPolicy.setConfig(config);

        PoliciesResource policies = getClientResource().authorization().policies();
        try (Response response = policies.create(newPolicy)) {
            assertEquals(Response.Status.CREATED.getStatusCode(), response.getStatus());
            PolicyRepresentation created = response.readEntity(PolicyRepresentation.class);
            return policies.policy(created.getId()).toRepresentation();
        }
    }

    private RealmResource getRealm() {
        try {
            return getAdminClient().realm("authz-test");
        } catch (Exception e) {
            throw new RuntimeException("Failed to create admin client", e);
        }
    }

    private ClientResource getClientResource() {
        ClientsResource clients = getRealm().clients();
        return clients.findByClientId("resource-server-test").stream()
                .map(representation -> clients.get(representation.getId()))
                .findFirst()
                .orElseThrow(() -> new RuntimeException("Expected client [resource-server-test]"));
    }
}

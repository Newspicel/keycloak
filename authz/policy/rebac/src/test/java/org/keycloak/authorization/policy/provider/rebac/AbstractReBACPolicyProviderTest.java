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

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.keycloak.authorization.AuthorizationProvider;
import org.keycloak.authorization.Decision;
import org.keycloak.authorization.attribute.Attributes;
import org.keycloak.authorization.identity.Identity;
import org.keycloak.authorization.model.Policy;
import org.keycloak.authorization.model.Resource;
import org.keycloak.authorization.model.ResourceServer;
import org.keycloak.authorization.model.Scope;
import org.keycloak.authorization.permission.ResourcePermission;
import org.keycloak.authorization.policy.evaluation.Evaluation;
import org.keycloak.authorization.policy.evaluation.EvaluationContext;
import org.keycloak.authorization.policy.evaluation.Realm;
import org.keycloak.representations.idm.authorization.DecisionStrategy;
import org.keycloak.representations.idm.authorization.Logic;
import org.keycloak.representations.idm.authorization.ReBACPolicyRepresentation;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class AbstractReBACPolicyProviderTest {

    @Test
    public void testGrantWhenCheckReturnsTrue() {
        RecordingClient client = new RecordingClient(true);
        ReBACPolicyRepresentation rep = createRep("document", "doc-1", "viewer", "user", "user-1", null);
        AbstractReBACPolicyProvider provider = new AbstractReBACPolicyProvider(client, (p, a) -> rep);

        TestEvaluation eval = new TestEvaluation("res-1", "my-resource", "document", "user-1");
        provider.evaluate(eval);

        assertTrue("Should grant when check returns true", eval.granted);
        assertEquals("document", client.lastRequest.getObjectType());
        assertEquals("doc-1", client.lastRequest.getObjectId());
        assertEquals("viewer", client.lastRequest.getRelation());
        assertEquals("user", client.lastRequest.getSubjectType());
        assertEquals("user-1", client.lastRequest.getSubjectId());
        assertNull(client.lastRequest.getSubjectRelation());
    }

    @Test
    public void testDenyWhenCheckReturnsFalse() {
        RecordingClient client = new RecordingClient(false);
        ReBACPolicyRepresentation rep = createRep("document", "doc-1", "editor", "user", "user-1", null);
        AbstractReBACPolicyProvider provider = new AbstractReBACPolicyProvider(client, (p, a) -> rep);

        TestEvaluation eval = new TestEvaluation("res-1", "my-resource", "document", "user-1");
        provider.evaluate(eval);

        assertFalse("Should not grant when check returns false", eval.granted);
    }

    @Test
    public void testFailClosedOnException() {
        ReBACClient client = new ReBACClient() {
            @Override
            public boolean check(CheckRequest request) {
                throw new ReBACException("Connection refused", true);
            }
            @Override
            public void validateConnection() {}
            @Override
            public void close() {}
        };
        ReBACPolicyRepresentation rep = createRep("document", "doc-1", "viewer", "user", "user-1", null);
        AbstractReBACPolicyProvider provider = new AbstractReBACPolicyProvider(client, (p, a) -> rep);

        TestEvaluation eval = new TestEvaluation("res-1", "my-resource", "document", "user-1");
        provider.evaluate(eval);

        assertFalse("Should not grant when client throws (fail-closed)", eval.granted);
    }

    @Test
    public void testPlaceholderResourceId() {
        RecordingClient client = new RecordingClient(true);
        ReBACPolicyRepresentation rep = createRep("document", "{resource.id}", "viewer", "user", "{identity.id}", null);
        AbstractReBACPolicyProvider provider = new AbstractReBACPolicyProvider(client, (p, a) -> rep);

        TestEvaluation eval = new TestEvaluation("abc-123", "my-doc", "document", "user-456");
        provider.evaluate(eval);

        assertTrue(eval.granted);
        assertEquals("abc-123", client.lastRequest.getObjectId());
        assertEquals("user-456", client.lastRequest.getSubjectId());
    }

    @Test
    public void testPlaceholderResourceType() {
        RecordingClient client = new RecordingClient(true);
        ReBACPolicyRepresentation rep = createRep("{resource.type}", "{resource.id}", "viewer", "user", "{identity.id}", null);
        AbstractReBACPolicyProvider provider = new AbstractReBACPolicyProvider(client, (p, a) -> rep);

        TestEvaluation eval = new TestEvaluation("res-1", "my-doc", "folder", "user-789");
        provider.evaluate(eval);

        assertTrue(eval.granted);
        assertEquals("folder", client.lastRequest.getObjectType());
        assertEquals("res-1", client.lastRequest.getObjectId());
    }

    @Test
    public void testPlaceholderResourceName() {
        RecordingClient client = new RecordingClient(true);
        ReBACPolicyRepresentation rep = createRep("document", "{resource.name}", "viewer", "user", "{identity.id}", null);
        AbstractReBACPolicyProvider provider = new AbstractReBACPolicyProvider(client, (p, a) -> rep);

        TestEvaluation eval = new TestEvaluation("res-1", "quarterly-report", "document", "user-1");
        provider.evaluate(eval);

        assertTrue(eval.granted);
        assertEquals("quarterly-report", client.lastRequest.getObjectId());
    }

    @Test
    public void testSubjectRelation() {
        RecordingClient client = new RecordingClient(true);
        ReBACPolicyRepresentation rep = createRep("document", "doc-1", "viewer", "group", "eng", "member");
        AbstractReBACPolicyProvider provider = new AbstractReBACPolicyProvider(client, (p, a) -> rep);

        TestEvaluation eval = new TestEvaluation("res-1", "my-resource", "document", "user-1");
        provider.evaluate(eval);

        assertTrue(eval.granted);
        assertEquals("member", client.lastRequest.getSubjectRelation());
    }

    @Test
    public void testNullResourceHandled() {
        RecordingClient client = new RecordingClient(true);
        ReBACPolicyRepresentation rep = createRep("document", "doc-1", "viewer", "user", "{identity.id}", null);
        AbstractReBACPolicyProvider provider = new AbstractReBACPolicyProvider(client, (p, a) -> rep);

        // evaluation with null resource
        TestEvaluation eval = new TestEvaluation(null, null, null, "user-1");
        provider.evaluate(eval);

        assertTrue(eval.granted);
        assertEquals("doc-1", client.lastRequest.getObjectId());
        assertEquals("user-1", client.lastRequest.getSubjectId());
    }

    // --- helpers ---

    private ReBACPolicyRepresentation createRep(String objectType, String objectId,
            String relation, String subjectType, String subjectId, String subjectRelation) {
        ReBACPolicyRepresentation rep = new ReBACPolicyRepresentation();
        rep.setObjectType(objectType);
        rep.setObjectId(objectId);
        rep.setRelation(relation);
        rep.setSubjectType(subjectType);
        rep.setSubjectId(subjectId);
        rep.setSubjectRelation(subjectRelation);
        return rep;
    }

    // --- test doubles ---

    static class RecordingClient implements ReBACClient {
        final boolean returnValue;
        CheckRequest lastRequest;

        RecordingClient(boolean returnValue) {
            this.returnValue = returnValue;
        }

        @Override
        public boolean check(CheckRequest request) {
            this.lastRequest = request;
            return returnValue;
        }

        @Override
        public void validateConnection() {}

        @Override
        public void close() {}
    }

    static class TestEvaluation implements Evaluation {
        boolean granted = false;
        private final ResourcePermission permission;
        private final EvaluationContext context;

        TestEvaluation(String resourceId, String resourceName, String resourceType, String identityId) {
            Resource resource = (resourceId != null) ? new StubResource(resourceId, resourceName, resourceType) : null;
            this.permission = new ResourcePermission(resource, Collections.emptyList(), null);
            this.context = new StubEvaluationContext(identityId);
        }

        @Override public ResourcePermission getPermission() { return permission; }
        @Override public EvaluationContext getContext() { return context; }
        @Override public Policy getPolicy() { return new StubPolicy(); }
        @Override public Realm getRealm() { return null; }
        @Override public AuthorizationProvider getAuthorizationProvider() { return null; }
        @Override public void grant() { this.granted = true; }
        @Override public void deny() { this.granted = false; }
        @Override public void denyIfNoEffect() {}
        @Override public Policy getParentPolicy() { return null; }
        @Override public Decision.Effect getEffect() { return granted ? Decision.Effect.PERMIT : Decision.Effect.DENY; }
        @Override public void setEffect(Decision.Effect effect) {}
    }

    static class StubEvaluationContext implements EvaluationContext {
        private final String identityId;

        StubEvaluationContext(String identityId) {
            this.identityId = identityId;
        }

        @Override
        public Identity getIdentity() {
            return new Identity() {
                @Override public String getId() { return identityId; }
                @Override public Attributes getAttributes() { return null; }
            };
        }

        @Override
        public Attributes getAttributes() { return null; }
    }

    static class StubResource implements Resource {
        private final String id;
        private final String name;
        private final String type;

        StubResource(String id, String name, String type) {
            this.id = id;
            this.name = name;
            this.type = type;
        }

        @Override public String getId() { return id; }
        @Override public String getName() { return name; }
        @Override public void setName(String name) {}
        @Override public String getDisplayName() { return name; }
        @Override public void setDisplayName(String name) {}
        @Override public Set<String> getUris() { return Collections.emptySet(); }
        @Override public void updateUris(Set<String> uri) {}
        @Override public String getType() { return type; }
        @Override public void setType(String type) {}
        @Override public List<Scope> getScopes() { return Collections.emptyList(); }
        @Override public String getIconUri() { return null; }
        @Override public void setIconUri(String iconUri) {}
        @Override public ResourceServer getResourceServer() { return null; }
        @Override public String getOwner() { return null; }
        @Override public boolean isOwnerManagedAccess() { return false; }
        @Override public void setOwnerManagedAccess(boolean ownerManagedAccess) {}
        @Override public void updateScopes(Set<Scope> scopes) {}
        @Override public Map<String, List<String>> getAttributes() { return Collections.emptyMap(); }
        @Override public String getSingleAttribute(String name) { return null; }
        @Override public List<String> getAttribute(String name) { return Collections.emptyList(); }
        @Override public void setAttribute(String name, List<String> values) {}
        @Override public void removeAttribute(String name) {}
    }

    static class StubPolicy implements Policy {
        @Override public String getId() { return "policy-1"; }
        @Override public String getType() { return "rebac"; }
        @Override public DecisionStrategy getDecisionStrategy() { return DecisionStrategy.UNANIMOUS; }
        @Override public void setDecisionStrategy(DecisionStrategy decisionStrategy) {}
        @Override public Logic getLogic() { return Logic.POSITIVE; }
        @Override public void setLogic(Logic logic) {}
        @Override public String getName() { return "test-rebac-policy"; }
        @Override public void setName(String name) {}
        @Override public String getDescription() { return null; }
        @Override public void setDescription(String description) {}
        @Override public ResourceServer getResourceServer() { return null; }
        @Override public Map<String, String> getConfig() { return Collections.emptyMap(); }
        @Override public void setConfig(Map<String, String> config) {}
        @Override public void removeConfig(String name) {}
        @Override public void putConfig(String name, String value) {}
        @Override public Set<Policy> getAssociatedPolicies() { return Collections.emptySet(); }
        @Override public Set<Resource> getResources() { return Collections.emptySet(); }
        @Override public Set<Scope> getScopes() { return Collections.emptySet(); }
        @Override public String getOwner() { return null; }
        @Override public void setOwner(String owner) {}
        @Override public void addScope(Scope scope) {}
        @Override public void removeScope(Scope scope) {}
        @Override public void addAssociatedPolicy(Policy associated) {}
        @Override public void removeAssociatedPolicy(Policy associated) {}
        @Override public void addResource(Resource resource) {}
        @Override public void removeResource(Resource resource) {}
    }
}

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

import java.util.function.BiFunction;

import org.keycloak.authorization.AuthorizationProvider;
import org.keycloak.authorization.identity.Identity;
import org.keycloak.authorization.model.Policy;
import org.keycloak.authorization.model.Resource;
import org.keycloak.authorization.permission.ResourcePermission;
import org.keycloak.authorization.policy.evaluation.Evaluation;
import org.keycloak.authorization.policy.provider.PolicyProvider;
import org.keycloak.representations.idm.authorization.ReBACPolicyRepresentation;

import org.jboss.logging.Logger;

/**
 * Abstract {@link PolicyProvider} that delegates authorization checks to a {@link ReBACClient}.
 * Resolves expression placeholders in policy configuration fields before building the check request.
 */
public class AbstractReBACPolicyProvider implements PolicyProvider {

    private static final Logger logger = Logger.getLogger(AbstractReBACPolicyProvider.class);

    private final ReBACClient client;
    private final BiFunction<Policy, AuthorizationProvider, ReBACPolicyRepresentation> representationFunction;

    public AbstractReBACPolicyProvider(ReBACClient client,
            BiFunction<Policy, AuthorizationProvider, ReBACPolicyRepresentation> representationFunction) {
        this.client = client;
        this.representationFunction = representationFunction;
    }

    @Override
    public void evaluate(Evaluation evaluation) {
        Policy policy = evaluation.getPolicy();
        ReBACPolicyRepresentation rep = representationFunction.apply(policy, evaluation.getAuthorizationProvider());
        ResourcePermission permission = evaluation.getPermission();
        Identity identity = evaluation.getContext().getIdentity();

        String objectType = resolvePlaceholders(rep.getObjectType(), permission, identity);
        String objectId = resolvePlaceholders(rep.getObjectId(), permission, identity);
        String relation = resolvePlaceholders(rep.getRelation(), permission, identity);
        String subjectType = resolvePlaceholders(rep.getSubjectType(), permission, identity);
        String subjectId = resolvePlaceholders(rep.getSubjectId(), permission, identity);
        String subjectRelation = rep.getSubjectRelation() != null
                ? resolvePlaceholders(rep.getSubjectRelation(), permission, identity)
                : null;

        CheckRequest request = CheckRequest.builder()
                .objectType(objectType)
                .objectId(objectId)
                .relation(relation)
                .subjectType(subjectType)
                .subjectId(subjectId)
                .subjectRelation(subjectRelation)
                .build();

        try {
            boolean allowed = client.check(request);
            if (allowed) {
                evaluation.grant();
            }
            logger.debugf("ReBAC policy %s evaluated with result %s for identity %s: %s",
                    policy.getName(), allowed, identity.getId(), request);
        } catch (ReBACException e) {
            // Fail-closed: do not grant on error
            logger.warnf(e, "ReBAC policy %s evaluation failed for identity %s (fail-closed): %s",
                    policy.getName(), identity.getId(), request);
        }
    }

    @Override
    public void close() {
    }

    private String resolvePlaceholders(String value, ResourcePermission permission, Identity identity) {
        if (value == null || !value.contains("{")) {
            return value;
        }

        String resolved = value;
        Resource resource = permission.getResource();

        if (resource != null) {
            if (resolved.contains("{resource.id}")) {
                resolved = resolved.replace("{resource.id}", nullSafe(resource.getId()));
            }
            if (resolved.contains("{resource.type}")) {
                resolved = resolved.replace("{resource.type}", nullSafe(resource.getType()));
            }
            if (resolved.contains("{resource.name}")) {
                resolved = resolved.replace("{resource.name}", nullSafe(resource.getName()));
            }
        }

        if (resolved.contains("{identity.id}")) {
            resolved = resolved.replace("{identity.id}", nullSafe(identity.getId()));
        }

        return resolved;
    }

    private static String nullSafe(String value) {
        return value != null ? value : "";
    }
}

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

/**
 * Immutable value object representing a ReBAC check request.
 */
public final class CheckRequest {

    private final String objectType;
    private final String objectId;
    private final String relation;
    private final String subjectType;
    private final String subjectId;
    private final String subjectRelation;

    private CheckRequest(Builder builder) {
        this.objectType = builder.objectType;
        this.objectId = builder.objectId;
        this.relation = builder.relation;
        this.subjectType = builder.subjectType;
        this.subjectId = builder.subjectId;
        this.subjectRelation = builder.subjectRelation;
    }

    public String getObjectType() {
        return objectType;
    }

    public String getObjectId() {
        return objectId;
    }

    public String getRelation() {
        return relation;
    }

    public String getSubjectType() {
        return subjectType;
    }

    public String getSubjectId() {
        return subjectId;
    }

    public String getSubjectRelation() {
        return subjectRelation;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {

        private String objectType;
        private String objectId;
        private String relation;
        private String subjectType;
        private String subjectId;
        private String subjectRelation;

        private Builder() {
        }

        public Builder objectType(String objectType) {
            this.objectType = objectType;
            return this;
        }

        public Builder objectId(String objectId) {
            this.objectId = objectId;
            return this;
        }

        public Builder relation(String relation) {
            this.relation = relation;
            return this;
        }

        public Builder subjectType(String subjectType) {
            this.subjectType = subjectType;
            return this;
        }

        public Builder subjectId(String subjectId) {
            this.subjectId = subjectId;
            return this;
        }

        public Builder subjectRelation(String subjectRelation) {
            this.subjectRelation = subjectRelation;
            return this;
        }

        public CheckRequest build() {
            return new CheckRequest(this);
        }
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("CheckRequest{");
        sb.append("object=").append(objectType).append(':').append(objectId);
        sb.append(", relation=").append(relation);
        sb.append(", subject=").append(subjectType).append(':').append(subjectId);
        if (subjectRelation != null) {
            sb.append('#').append(subjectRelation);
        }
        sb.append('}');
        return sb.toString();
    }
}

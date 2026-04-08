import { useTranslation } from "react-i18next";
import { TextControl } from "@keycloak/keycloak-ui-shared";

export const ReBAC = () => {
  const { t } = useTranslation();

  return (
    <>
      <TextControl
        name="objectType"
        label={t("rebacObjectType")}
        labelIcon={t("rebacObjectTypeHelp")}
        rules={{ required: t("required") }}
      />
      <TextControl
        name="objectId"
        label={t("rebacObjectId")}
        labelIcon={t("rebacObjectIdHelp")}
        rules={{ required: t("required") }}
      />
      <TextControl
        name="relation"
        label={t("rebacRelation")}
        labelIcon={t("rebacRelationHelp")}
        rules={{ required: t("required") }}
      />
      <TextControl
        name="subjectType"
        label={t("rebacSubjectType")}
        labelIcon={t("rebacSubjectTypeHelp")}
        rules={{ required: t("required") }}
      />
      <TextControl
        name="subjectId"
        label={t("rebacSubjectId")}
        labelIcon={t("rebacSubjectIdHelp")}
        rules={{ required: t("required") }}
      />
      <TextControl
        name="subjectRelation"
        label={t("rebacSubjectRelation")}
        labelIcon={t("rebacSubjectRelationHelp")}
      />
    </>
  );
};

package scim

import (
	"net/http"
	"strings"

	. "github.com/shibingli/ydx/auth/directory/scim"
	"github.com/shibingli/ydx/errs"
)

// handleServiceProviderConfig serves GET /ServiceProviderConfig. | handleServiceProviderConfig 提供
// GET /ServiceProviderConfig。
func (s *Server) handleServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	if err := s.authorize(r, ActionRead, ResourceServiceProviderConfig); err != nil {
		writeError(w, err)
		return
	}
	writeSCIM(w, http.StatusOK, s.serviceProviderConfig(r))
}

// serviceProviderConfig builds the discovery document. | serviceProviderConfig 构建发现文档。
func (s *Server) serviceProviderConfig(r *http.Request) *ServiceProviderConfig {
	config := &ServiceProviderConfig{
		Schemas:          []string{ServiceProviderConfigSchema},
		DocumentationURI: s.documentationURI,
		Patch:            FeatureSupport{Supported: true},
		Bulk: BulkSupport{
			Supported:      true,
			MaxOperations:  s.bulkMaxOperations,
			MaxPayloadSize: s.bulkMaxPayloadSize,
		},
		Filter:         FilterSupport{Supported: true, MaxResults: s.maxResults},
		ChangePassword: FeatureSupport{Supported: s.passwordProvisioningConfigured()},
		Sort:           FeatureSupport{Supported: true},
		ETag:           FeatureSupport{Supported: true},
		AuthenticationSchemes: []AuthenticationScheme{
			{
				Type:             "oauthbearertoken",
				Name:             "OAuth Bearer Token",
				Description:      "Authentication using an OAuth 2.0 bearer token | 使用 OAuth 2.0 持有者令牌认证",
				SpecURI:          "https://www.rfc-editor.org/info/rfc6750",
				DocumentationURI: s.documentationURI,
				Primary:          true,
			},
		},
		Meta: &Meta{
			ResourceType: ResourceTypeNameType,
			Location:     s.baseURLFor(r) + "/ServiceProviderConfig",
		},
	}
	return config
}

// handleResourceTypes serves GET /ResourceTypes. | handleResourceTypes 提供 GET /ResourceTypes。
func (s *Server) handleResourceTypes(w http.ResponseWriter, r *http.Request) {
	if err := s.authorize(r, ActionRead, ResourceResourceType); err != nil {
		writeError(w, err)
		return
	}
	definitions := s.resourceTypes(r)
	resources := make([]any, 0, len(definitions))
	for _, definition := range definitions {
		resources = append(resources, definition)
	}
	writeSCIM(w, http.StatusOK, listEnvelope(resources))
}

// handleResourceType serves GET /ResourceTypes/{name}. | handleResourceType 提供
// GET /ResourceTypes/{name}。
func (s *Server) handleResourceType(w http.ResponseWriter, r *http.Request, name string) {
	if err := s.authorize(r, ActionRead, ResourceResourceType); err != nil {
		writeError(w, err)
		return
	}
	for _, definition := range s.resourceTypes(r) {
		if strings.EqualFold(definition.ID, name) || strings.EqualFold(definition.Name, name) {
			writeSCIM(w, http.StatusOK, definition)
			return
		}
	}
	writeError(w, errs.Detail(ErrNotFound, "unknown resource type %q | 未知资源类型 %q", name, name))
}

// handleSchemas serves GET /Schemas. | handleSchemas 提供 GET /Schemas。
func (s *Server) handleSchemas(w http.ResponseWriter, r *http.Request) {
	if err := s.authorize(r, ActionRead, ResourceSchemaDefinition); err != nil {
		writeError(w, err)
		return
	}
	definitions := s.schemaDefinitions(r)
	resources := make([]any, 0, len(definitions))
	for _, definition := range definitions {
		resources = append(resources, definition)
	}
	writeSCIM(w, http.StatusOK, listEnvelope(resources))
}

// handleSchema serves GET /Schemas/{urn}. | handleSchema 提供 GET /Schemas/{urn}。
func (s *Server) handleSchema(w http.ResponseWriter, r *http.Request, urn string) {
	if err := s.authorize(r, ActionRead, ResourceSchemaDefinition); err != nil {
		writeError(w, err)
		return
	}
	for _, definition := range s.schemaDefinitions(r) {
		if strings.EqualFold(definition.ID, urn) {
			writeSCIM(w, http.StatusOK, definition)
			return
		}
	}
	writeError(w, errs.Detail(ErrNotFound, "unknown schema %q | 未知 Schema %q", urn, urn))
}

// listEnvelope wraps resources in a discovery ListResponse. | listEnvelope 把资源包装为发现
// ListResponse。
func listEnvelope(resources []any) ListResponse {
	return ListResponse{
		Schemas:      []string{ListResponseSchema},
		TotalResults: len(resources),
		StartIndex:   1,
		ItemsPerPage: len(resources),
		Resources:    resources,
	}
}

// resourceTypes returns the User and Group resource type definitions. | resourceTypes 返回 User 与
// Group 资源类型定义。
func (s *Server) resourceTypes(r *http.Request) []*ResourceTypeDefinition {
	base := s.baseURLFor(r)
	return []*ResourceTypeDefinition{
		{
			Schemas:     []string{ResourceTypeSchema},
			ID:          ResourceTypeNameUser,
			Name:        ResourceTypeNameUser,
			Endpoint:    "/Users",
			Description: "User Account | 用户账号",
			Schema:      UserSchema,
			SchemaExtensions: []SchemaExtension{
				{Schema: EnterpriseUserSchema, Required: false},
			},
			Meta: &Meta{
				ResourceType: ResourceTypeNameType,
				Location:     base + "/ResourceTypes/" + ResourceTypeNameUser,
			},
		},
		{
			Schemas:     []string{ResourceTypeSchema},
			ID:          ResourceTypeNameGroup,
			Name:        ResourceTypeNameGroup,
			Endpoint:    "/Groups",
			Description: "Group | 组",
			Schema:      GroupSchema,
			Meta: &Meta{
				ResourceType: ResourceTypeNameType,
				Location:     base + "/ResourceTypes/" + ResourceTypeNameGroup,
			},
		},
	}
}

// schemaDefinitions returns the User, Group and EnterpriseUser schemas. | schemaDefinitions 返回
// User、Group 与 EnterpriseUser Schema。
func (s *Server) schemaDefinitions(r *http.Request) []*SchemaDefinition {
	base := s.baseURLFor(r)
	definitions := []*SchemaDefinition{
		{
			Schemas:     []string{SchemaSchema},
			ID:          UserSchema,
			Name:        ResourceTypeNameUser,
			Description: "User Account | 用户账号",
			Attributes:  UserSchemaAttributes(),
		},
		{
			Schemas:     []string{SchemaSchema},
			ID:          EnterpriseUserSchema,
			Name:        "EnterpriseUser",
			Description: "Enterprise User Extension | 企业用户扩展",
			Attributes:  EnterpriseUserSchemaAttributes(),
		},
		{
			Schemas:     []string{SchemaSchema},
			ID:          GroupSchema,
			Name:        ResourceTypeNameGroup,
			Description: "Group | 组",
			Attributes:  GroupSchemaAttributes(),
		},
	}
	for _, definition := range definitions {
		definition.Meta = &Meta{
			ResourceType: ResourceTypeNameSchema,
			Location:     base + "/Schemas/" + definition.ID,
		}
	}
	return definitions
}

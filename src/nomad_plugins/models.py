from datetime import datetime
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    SerializationInfo,
    SerializerFunctionWrapHandler,
    model_serializer,
)
from pydantic.json_schema import SkipJsonSchema

from nomad_plugins.pyproject import Author, PluginEntryPoint
from nomad_plugins.transform import PluginType, ProjectKind


class RepositoryStatus(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    archived: bool
    fork: bool
    stars: int
    created_at: datetime | None = Field(default=None, alias='createdAt')
    last_pushed_at: datetime | None = Field(default=None, alias='lastPushedAt')
    default_branch: str | None = Field(default=None, alias='defaultBranch')
    parent_repository_url: HttpUrl | None = Field(
        default=None,
        alias='parentRepositoryUrl',
    )
    source_repository_url: HttpUrl | None = Field(
        default=None,
        alias='sourceRepositoryUrl',
    )


class DeploymentInfo(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    on_central: bool = Field(alias='onCentral')
    on_example_oasis: bool = Field(alias='onExampleOasis')


class Plugin(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    name: str
    description: str = ''
    repository_url: HttpUrl = Field(alias='repositoryUrl')
    documentation_url: HttpUrl | None = Field(default=None, alias='documentationUrl')
    pypi_url: HttpUrl | None = Field(default=None, alias='pypiUrl')
    owner: str
    owner_type: str | None = Field(default=None, alias='ownerType')
    entrypoints: list[PluginEntryPoint] = Field(default_factory=list)
    plugin_types: list[PluginType] | None = Field(default=None, alias='pluginTypes')
    dependencies: list[str] = Field(default_factory=list)
    status: RepositoryStatus
    deployment: DeploymentInfo
    project_kind: ProjectKind = Field(alias='projectKind')
    registry_visible: bool = Field(alias='registryVisible')
    metadata_source: Literal['pyproject.toml'] = Field(alias='metadataSource')
    discovery_warnings: list[str] = Field(
        default_factory=list,
        alias='discoveryWarnings',
    )
    project_path: SkipJsonSchema[str | None] = Field(default=None, exclude=True)
    declared_repository_url: SkipJsonSchema[HttpUrl | None] = Field(
        default=None,
        exclude=True,
    )
    homepage_url: SkipJsonSchema[HttpUrl | None] = Field(default=None, exclude=True)
    issues_url: SkipJsonSchema[HttpUrl | None] = Field(default=None, exclude=True)
    authors: SkipJsonSchema[list[Author]] = Field(default_factory=list, exclude=True)
    maintainers: SkipJsonSchema[list[Author]] = Field(
        default_factory=list, exclude=True
    )

    @model_serializer(mode='wrap')
    def serialize_model(
        self,
        handler: SerializerFunctionWrapHandler,
        info: SerializationInfo,
    ) -> dict[str, Any]:
        data = handler(self)
        if self.plugin_types is None:
            data['pluginTypes' if info.by_alias else 'plugin_types'] = None
        return data

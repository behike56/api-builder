"""Parse OpenAPI YAML using a single document and JSON-compatible data types."""

import re

import yaml


class _OpenAPILoader(yaml.SafeLoader):
    yaml_implicit_resolvers = {}

    def compose_node(self, parent, index):
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent) or event.tag is not None:
            raise ValueError('YAML aliases and explicit tags are outside this profile')
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in mapping:
                raise ValueError('YAML mapping keys must be unique strings')
            if key == '<<' and key_node.style is None:
                raise ValueError('YAML merge keys are outside this profile')
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


_OpenAPILoader.add_implicit_resolver('tag:yaml.org,2002:null', re.compile(r'^(?:null)?$'), ['n', ''])
_OpenAPILoader.add_implicit_resolver('tag:yaml.org,2002:bool', re.compile(r'^(?:true|false)$'), ['t', 'f'])
_OpenAPILoader.add_implicit_resolver('tag:yaml.org,2002:int', re.compile(r'^-?(?:0|[1-9][0-9]*)$'), '-0123456789')
_OpenAPILoader.add_implicit_resolver(
    'tag:yaml.org,2002:float', re.compile(r'^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?$'),
    '-0123456789',
)


def load_openapi_yaml(raw):
    try:
        return yaml.load(raw.decode('utf-8-sig'), Loader=_OpenAPILoader)
    except yaml.YAMLError as exc:
        raise ValueError('invalid OpenAPI YAML') from exc

"""Read the versioned JSON assets bundled with the evaluation code."""
from importlib.resources import files
import json


def load_json_resource(name):
    data = files('security_design_ir').joinpath('schemas', name)
    return json.loads(data.read_text(encoding='utf-8'))

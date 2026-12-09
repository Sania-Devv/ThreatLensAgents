
from parser.mapping_validator import validate_mapping


def create_mapping(available_fields, analyst_choices):

    mapping = {
        standard: original
        for standard, original in analyst_choices.items()
        if original
    }

    result = validate_mapping(mapping, available_fields)

    return {
        "mapping": mapping,
        "validation": result
    }

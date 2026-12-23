"""The E2B template that hosts the sandbox image.

The image is built from `raksa_core/sandbox/e2b.Dockerfile`; its dependency
list is `raksa_core/sandbox/requirements.txt`, shared with the Docker sandbox
image. The alias below is how E2B addresses the template: it is the name the
owner passes to `e2b template create` and the name the E2B runner requests.
"""

from typing import Final

TEMPLATE_NAME: Final = "raksa-sandbox"
"""The E2B template alias. The E2B runner asks for this template."""

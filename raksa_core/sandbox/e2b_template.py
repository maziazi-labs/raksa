"""The E2B template that hosts the sandbox image.

The image is built from `raksa_core/sandbox/e2b.Dockerfile`; its dependency
list is `raksa_core/sandbox/requirements.txt`, which the Docker sandbox image
(#29) will share. The alias below is how E2B addresses the template: it is the
name the owner passes to `e2b template create` and the name the E2B runner (#33)
will request.
"""

from typing import Final

TEMPLATE_NAME: Final = "raksa-sandbox"
"""The E2B template alias. The E2B runner (#33) will ask for this template."""

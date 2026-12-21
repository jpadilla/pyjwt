class RemovedInPyjwt3Warning(DeprecationWarning):
    """Warning for features that will be removed in PyJWT 3."""

    pass


class InsecureAlgorithmsWarning(UserWarning):
    """Warning emitted when a ``str`` or ``bytes`` key is decoded with an
    ``algorithms`` list that mixes HMAC and asymmetric algorithms. Unlike
    :class:`RemovedInPyjwt3Warning`, it is shown by default. PyJWT 3 raises
    :class:`~jwt.exceptions.InvalidAlgorithmError` instead."""

    pass


class InsecureKeyLengthWarning(UserWarning):
    """Warning emitted when a cryptographic key is shorter than the minimum
    recommended length. See :ref:`key-length-validation` for details."""

    pass

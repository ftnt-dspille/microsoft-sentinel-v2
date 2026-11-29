from connectors.core.connector import Connector, get_logger

from .operations import check_health, operations

logger = get_logger('microsoft-sentinel-v2')


class MicrosoftSentinel(Connector):
    def execute(self, config, operation, params, **kwargs):
        action = operations.get(operation)
        if action is None:
            raise ValueError('Unknown operation: {0}'.format(operation))
        logger.info('Executing action {0}'.format(operation))
        # The platform may pass extra keywords (for example env); the operations take config and params only.
        return action(config, params or {})

    def check_health(self, config, **kwargs):
        return check_health(config, **kwargs)

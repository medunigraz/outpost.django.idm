from django.apps import AppConfig


class DefaultConfig(AppConfig):
    name = __package__

    def ready(self):
        from . import signals, tasks

        signals.account_updated.connect(tasks.IDMTasks.user.delay)

from django.apps import AppConfig


class DefaultConfig(AppConfig):
    name = __package__

    def ready(self):
        from global_permissions.models import GlobalPermission
        from . import signals, tasks

        GlobalPermission.objects.update_or_create(
            codename="idm_hooks_account", defaults={"name": "Run account update hook"}
        )

        signals.account_updated.connect(
            lambda sender, signal, username, usergroup, **kwargs: tasks.IDMTasks.user.delay(
                username, usergroup
            )
        )

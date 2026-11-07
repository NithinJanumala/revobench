"""Target adapters: translate the scenario engine's common vocabulary into one system's
protocol. None of these import lab_app or experiments/; all stay black-box.
"""

from tester.adapters.base import Session, Stream, TargetAdapter, nonce_from_body
from tester.adapters.lab import LabAdapter
from tester.adapters.mattermost import MattermostAdapter
from tester.adapters.rocketchat import RocketChatAdapter
from tester.adapters.tomcat import TomcatAdapter

__all__ = ["TargetAdapter", "Stream", "Session", "nonce_from_body",
           "LabAdapter", "MattermostAdapter", "RocketChatAdapter", "TomcatAdapter"]

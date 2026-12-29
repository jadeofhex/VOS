"""Reinforcement Learning Decision Engine for VOS.

Learns optimal exploit strategies from engagement outcomes using:
- Q-Learning with function approximation (simple neural network)
- Experience replay buffer
- Epsilon-greedy exploration with decay
- Reward shaping based on vulnerability severity and confirmation
- Policy improvement over multiple engagements

State Representation:
    - Vulnerability type (one-hot encoded from KB categories)
    - Target framework/language
    - Defenses detected (sanitization, parameterized queries, etc.)
    - Previous attempt outcomes
    - Time since last attempt

Action Space:
    - Exploit strategy selection (payload type, endpoint, method)
    - Retry vs. skip decision
    - Escalation to different vulnerability type
"""

import json
import logging
import math
import random
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


# =============================================================================
# Data Models
# =============================================================================


@dataclass
class EngagementState:
    """State representation for RL decision making."""
    vuln_type: str
    target_language: str = ""
    target_framework: str = ""
    defenses_detected: list[str] = field(default_factory=list)
    previous_attempts: int = 0
    last_outcome: str = ""  # "confirmed", "failed", "not_exploitable"
    time_since_last: float = 0.0
    
    def to_vector(self, vuln_types: list[str]) -> list[float]:
        """Convert state to feature vector."""
        vector = []
        
        # One-hot encode vulnerability type
        for vt in vuln_types:
            vector.append(1.0 if vt == self.vuln_type else 0.0)
        
        # Language encoding
        lang_map = {"python": 0, "javascript": 1, "typescript": 2, "go": 3, "java": 4, "php": 5, "ruby": 6}
        vector.append(lang_map.get(self.target_language, 7) / 7.0)
        
        # Framework encoding
        fw_map = {"express": 0, "flask": 1, "django": 2, "fastapi": 3, "spring": 4, "rails": 5, "gin": 6}
        vector.append(fw_map.get(self.target_framework, 7) / 7.0)
        
        # Defense count (normalized)
        vector.append(len(self.defenses_detected) / 10.0)
        
        # Previous attempts (normalized, capped at 5)
        vector.append(min(self.previous_attempts, 5) / 5.0)
        
        # Last outcome
        outcome_map = {"confirmed": 1.0, "partial": 0.5, "failed": 0.0, "not_exploitable": -0.5}
        vector.append(outcome_map.get(self.last_outcome, 0.0))
        
        # Time since last (log scale)
        vector.append(math.log1p(self.time_since_last) / 10.0)
        
        return vector


@dataclass
class Action:
    """Action in the RL decision space."""
    strategy: str  # "standard", "alternative", "chained", "escalate", "skip"
    payload_variant: int = 0
    endpoint_override: str = ""
    confidence_threshold: float = 0.5


@dataclass
class Experience:
    """A single experience tuple for replay."""
    state: list[float]
    action: Action
    reward: float
    next_state: list[float]
    done: bool
    timestamp: float = field(default_factory=time.time)


# =============================================================================
# Simple Neural Network for Q-Learning
# =============================================================================


class SimpleQNetwork:
    """Simple feedforward neural network for Q-value estimation.
    
    Architecture: input_dim -> 64 -> 64 -> action_dim
    Uses ReLU activation, Adam optimizer.
    """
    
    def __init__(self, input_dim: int, action_dim: int, hidden_dim: int = 64):
        self.input_dim = input_dim
        self.action_dim = action_dim
        self.hidden_dim = hidden_dim
        
        # Initialize weights (Xavier initialization)
        scale1 = math.sqrt(2.0 / (input_dim + hidden_dim))
        scale2 = math.sqrt(2.0 / (hidden_dim + hidden_dim))
        scale3 = math.sqrt(2.0 / (hidden_dim + action_dim))
        
        self.W1 = [[random.gauss(0, scale1) for _ in range(hidden_dim)] for _ in range(input_dim)]
        self.b1 = [0.0] * hidden_dim
        
        self.W2 = [[random.gauss(0, scale2) for _ in range(hidden_dim)] for _ in range(hidden_dim)]
        self.b2 = [0.0] * hidden_dim
        
        self.W3 = [[random.gauss(0, scale3) for _ in range(action_dim)] for _ in range(hidden_dim)]
        self.b3 = [0.0] * action_dim
        
        # Adam optimizer state
        self.m1 = [[0.0] * hidden_dim for _ in range(input_dim)]
        self.v1 = [[0.0] * hidden_dim for _ in range(input_dim)]
        self.m2 = [[0.0] * hidden_dim for _ in range(hidden_dim)]
        self.v2 = [[0.0] * hidden_dim for _ in range(hidden_dim)]
        self.m3 = [[0.0] * action_dim for _ in range(hidden_dim)]
        self.v3 = [[0.0] * action_dim for _ in range(hidden_dim)]
        
        self.t = 0  # Time step for Adam
    
    def forward(self, x: list[float]) -> list[float]:
        """Forward pass, returns Q-values for each action."""
        # Layer 1: input -> hidden (ReLU)
        h1 = []
        for j in range(self.hidden_dim):
            val = self.b1[j]
            for i in range(self.input_dim):
                val += x[i] * self.W1[i][j]
            h1.append(max(0.0, val))  # ReLU
        
        # Layer 2: hidden -> hidden (ReLU)
        h2 = []
        for j in range(self.hidden_dim):
            val = self.b2[j]
            for i in range(self.hidden_dim):
                val += h1[i] * self.W2[i][j]
            h2.append(max(0.0, val))  # ReLU
        
        # Layer 3: hidden -> output (linear)
        output = []
        for j in range(self.action_dim):
            val = self.b3[j]
            for i in range(self.hidden_dim):
                val += h2[i] * self.W3[i][j]
            output.append(val)
        
        return output
    
    def train_step(self, x: list[float], target_q: list[float], lr: float = 0.001):
        """Single training step with Adam optimizer."""
        self.t += 1
        beta1, beta2, eps = 0.9, 0.999, 1e-8
        
        # Forward pass (store activations for backprop)
        h1 = []
        for j in range(self.hidden_dim):
            val = self.b1[j]
            for i in range(self.input_dim):
                val += x[i] * self.W1[i][j]
            h1.append(max(0.0, val))
        
        h2 = []
        for j in range(self.hidden_dim):
            val = self.b2[j]
            for i in range(self.hidden_dim):
                val += h1[i] * self.W2[i][j]
            h2.append(max(0.0, val))
        
        output = []
        for j in range(self.action_dim):
            val = self.b3[j]
            for i in range(self.hidden_dim):
                val += h2[i] * self.W3[i][j]
            output.append(val)
        
        # Compute gradients (MSE loss)
        d_output = [2.0 * (output[j] - target_q[j]) / len(target_q) for j in range(self.action_dim)]
        
        # Backprop through layer 3
        d_h2 = [0.0] * self.hidden_dim
        for i in range(self.hidden_dim):
            for j in range(self.action_dim):
                d_h2[i] += d_output[j] * self.W3[i][j]
                self.m3[j][i] = beta1 * self.m3[j][i] + (1 - beta1) * d_output[j] * h2[i]
                self.v3[j][i] = beta2 * self.v3[j][i] + (1 - beta2) * (d_output[j] * h2[i]) ** 2
                m_hat = self.m3[j][i] / (1 - beta1 ** self.t)
                v_hat = self.v3[j][i] / (1 - beta2 ** self.t)
                self.W3[i][j] -= lr * m_hat / (math.sqrt(v_hat) + eps)
        
        # Backprop through layer 2 (ReLU derivative)
        d_h1 = [0.0] * self.hidden_dim
        for i in range(self.hidden_dim):
            if h2[i] > 0:  # ReLU derivative
                for j in range(self.hidden_dim):
                    d_h1[i] += d_h2[j] * self.W2[i][j]
                    self.m2[j][i] = beta1 * self.m2[j][i] + (1 - beta1) * d_h2[j] * h1[i]
                    self.v2[j][i] = beta2 * self.v2[j][i] + (1 - beta2) * (d_h2[j] * h1[i]) ** 2
                    m_hat = self.m2[j][i] / (1 - beta1 ** self.t)
                    v_hat = self.v2[j][i] / (1 - beta2 ** self.t)
                    self.W2[i][j] -= lr * m_hat / (math.sqrt(v_hat) + eps)
        
        # Backprop through layer 1
        for i in range(self.input_dim):
            for j in range(self.hidden_dim):
                if h1[j] > 0:
                    grad = d_h1[j] * x[i]
                    self.m1[j][i] = beta1 * self.m1[j][i] + (1 - beta1) * grad
                    self.v1[j][i] = beta2 * self.v1[j][i] + (1 - beta2) * grad ** 2
                    m_hat = self.m1[j][i] / (1 - beta1 ** self.t)
                    v_hat = self.v1[j][i] / (1 - beta2 ** self.t)
                    self.W1[i][j] -= lr * m_hat / (math.sqrt(v_hat) + eps)
        
        # Update biases
        for j in range(self.action_dim):
            self.b3[j] -= lr * d_output[j]
    
    def save(self, path: Path):
        """Save model to disk."""
        data = {
            "input_dim": self.input_dim,
            "action_dim": self.action_dim,
            "hidden_dim": self.hidden_dim,
            "W1": self.W1, "b1": self.b1,
            "W2": self.W2, "b2": self.b2,
            "W3": self.W3, "b3": self.b3,
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
    
    @classmethod
    def load(cls, path: Path) -> "SimpleQNetwork":
        """Load model from disk."""
        data = json.loads(path.read_text())
        net = cls(data["input_dim"], data["action_dim"], data["hidden_dim"])
        net.W1 = data["W1"]; net.b1 = data["b1"]
        net.W2 = data["W2"]; net.b2 = data["b2"]
        net.W3 = data["W3"]; net.b3 = data["b3"]
        return net


# =============================================================================
# Replay Buffer
# =============================================================================


class ReplayBuffer:
    """Experience replay buffer with prioritized sampling."""
    
    def __init__(self, max_size: int = 10000):
        self.max_size = max_size
        self.buffer: deque[Experience] = deque(maxlen=max_size)
        self.priorities: deque[float] = deque(maxlen=max_size)
    
    def push(self, experience: Experience, priority: float = 1.0):
        """Add experience to buffer."""
        self.buffer.append(experience)
        self.priorities.append(priority)
    
    def sample(self, batch_size: int) -> list[Experience]:
        """Sample a batch of experiences (prioritized)."""
        if len(self.buffer) == 0:
            return []
        
        # Prioritized sampling
        total = sum(self.priorities)
        probs = [p / total for p in self.priorities]
        
        indices = random.choices(range(len(self.buffer)), weights=probs, k=min(batch_size, len(self.buffer)))
        return [self.buffer[i] for i in indices]
    
    def update_priority(self, index: int, new_priority: float):
        """Update priority for an experience."""
        if 0 <= index < len(self.priorities):
            self.priorities[index] = max(new_priority, 0.1)
    
    def __len__(self) -> int:
        return len(self.buffer)


# =============================================================================
# RL Decision Engine
# =============================================================================


class RLDecisionEngine:
    """Reinforcement Learning engine for exploit strategy selection.
    
    Learns from engagement outcomes to improve exploit success rates over time.
    """
    
    # Action space
    ACTIONS = ["standard", "alternative", "chained", "escalate", "skip"]
    ACTION_DIM = len(ACTIONS)
    
    def __init__(
        self,
        vuln_types: Optional[list[str]] = None,
        model_path: Optional[Path] = None,
        epsilon_start: float = 1.0,
        epsilon_end: float = 0.01,
        epsilon_decay: float = 0.995,
        gamma: float = 0.95,
        learning_rate: float = 0.001,
        batch_size: int = 32,
    ):
        self.vuln_types = vuln_types or [
            "sql_injection", "command_injection", "xss", "path_traversal",
            "unsafe_deserialization", "ssrf", "idor", "broken_auth", "jwt_flaws",
        ]
        self.state_dim = len(self.vuln_types) + 6  # one-hot + 6 features
        
        # Q-network
        if model_path and model_path.exists():
            self.q_network = SimpleQNetwork.load(model_path)
            logger.info(f"Loaded Q-network from {model_path}")
        else:
            self.q_network = SimpleQNetwork(self.state_dim, self.ACTION_DIM)
            logger.info("Initialized new Q-network")
        
        self.model_path = model_path
        
        # Exploration parameters
        self.epsilon = epsilon_start
        self.epsilon_end = epsilon_end
        self.epsilon_decay = epsilon_decay
        self.gamma = gamma
        self.learning_rate = learning_rate
        self.batch_size = batch_size
        
        # Replay buffer
        self.replay_buffer = ReplayBuffer(max_size=10000)
        
        # Statistics
        self.stats = {
            "total_decisions": 0,
            "total_explorations": 0,
            "total_exploitations": 0,
            "total_train_steps": 0,
            "avg_reward": 0.0,
            "reward_history": [],
        }
    
    def select_action(self, state: EngagementState) -> Action:
        """Select an action using epsilon-greedy policy."""
        self.stats["total_decisions"] += 1
        
        state_vector = state.to_vector(self.vuln_types)
        
        # Epsilon-greedy exploration
        if random.random() < self.epsilon:
            self.stats["total_explorations"] += 1
            action_idx = random.randint(0, self.ACTION_DIM - 1)
        else:
            self.stats["total_exploitations"] += 1
            q_values = self.q_network.forward(state_vector)
            action_idx = q_values.index(max(q_values))
        
        # Decay epsilon
        self.epsilon = max(self.epsilon_end, self.epsilon * self.epsilon_decay)
        
        return Action(
            strategy=self.ACTIONS[action_idx],
            payload_variant=action_idx,
        )
    
    def record_outcome(
        self,
        state: EngagementState,
        action: Action,
        next_state: EngagementState,
        confirmed: bool,
        severity: str = "unknown",
        confidence: float = 0.0,
    ):
        """Record an engagement outcome and learn from it."""
        
        # Calculate reward
        reward = self._calculate_reward(confirmed, severity, confidence)
        
        # Convert states to vectors
        state_vector = state.to_vector(self.vuln_types)
        next_state_vector = next_state.to_vector(self.vuln_types)
        
        # Store experience
        experience = Experience(
            state=state_vector,
            action=action,
            reward=reward,
            next_state=next_state_vector,
            done=confirmed,  # Episode ends on confirmation
        )
        
        # Priority based on reward magnitude
        priority = abs(reward) + 1.0
        self.replay_buffer.push(experience, priority)
        
        # Track reward
        self.stats["reward_history"].append(reward)
        self.stats["avg_reward"] = sum(self.stats["reward_history"]) / len(self.stats["reward_history"])
        
        # Train on batch
        if len(self.replay_buffer) >= self.batch_size:
            self._train_batch()
    
    def _calculate_reward(self, confirmed: bool, severity: str, confidence: float) -> float:
        """Calculate reward based on outcome."""
        if confirmed:
            # Base reward for confirmation
            severity_rewards = {
                "critical": 100.0,
                "high": 75.0,
                "medium": 50.0,
                "low": 25.0,
                "info": 10.0,
            }
            base = severity_rewards.get(severity, 50.0)
            
            # Bonus for high confidence
            bonus = confidence * 20.0
            
            return base + bonus
        else:
            # Penalty for failure
            return -10.0
    
    def _train_batch(self):
        """Train the Q-network on a batch of experiences."""
        batch = self.replay_buffer.sample(self.batch_size)
        
        for exp in batch:
            # Current Q-values
            q_values = self.q_network.forward(exp.state)
            
            # Target Q-values (Bellman equation)
            target_q = q_values.copy()
            
            if not exp.done:
                # Q(s,a) = r + gamma * max(Q(s',a'))
                next_q = self.q_network.forward(exp.next_state)
                target_q[exp.action.payload_variant % self.ACTION_DIM] = (
                    exp.reward + self.gamma * max(next_q)
                )
            else:
                # Terminal state
                target_q[exp.action.payload_variant % self.ACTION_DIM] = exp.reward
            
            # Train
            self.q_network.train_step(exp.state, target_q, self.learning_rate)
            self.stats["total_train_steps"] += 1
    
    def save(self):
        """Save the model and statistics."""
        if self.model_path:
            self.q_network.save(self.model_path)
            
            # Save stats
            stats_path = self.model_path.with_suffix(".stats.json")
            stats_path.write_text(json.dumps(self.stats, indent=2))
            
            logger.info(f"Saved RL model to {self.model_path}")
    
    def get_stats(self) -> dict:
        """Get learning statistics."""
        return {
            **self.stats,
            "epsilon": self.epsilon,
            "replay_buffer_size": len(self.replay_buffer),
            "q_network": {
                "input_dim": self.q_network.input_dim,
                "hidden_dim": self.q_network.hidden_dim,
                "action_dim": self.q_network.action_dim,
            },
        }
    
    def predict_best_action(self, state: EngagementState) -> tuple[Action, list[float]]:
        """Predict the best action without exploration (for evaluation)."""
        state_vector = state.to_vector(self.vuln_types)
        q_values = self.q_network.forward(state_vector)
        action_idx = q_values.index(max(q_values))
        
        return Action(
            strategy=self.ACTIONS[action_idx],
            payload_variant=action_idx,
        ), q_values
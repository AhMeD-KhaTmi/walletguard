"""Explicit lab qualification provenance and pure runtime composition."""
import hashlib
import json
from pathlib import Path

from ml.corroborated_policy import CorroboratedPolicy


def digest(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class Qualification:
    def __init__(self, config, base):
        from waf.config import Config
        fixed=Config()
        for name in ("budgets","wallet_capacity","wallet_refill_per_s","wallet_small_capacity","wallet_small_refill_per_s","wallet_small_task_max","products_capacity","products_refill_per_s","max_output_cap","strike_limit","strike_window_s","account_pressure_bans","spend_cap_microusd","spend_period","c4_eval_retry_s","c4_redis_operation_s"):
            if getattr(config,name)!=getattr(fixed,name):
                raise ValueError("qualification policy defaults changed: "+name)
        if config.ban_ttl_s not in (6,600):raise ValueError("qualification TTL must be normal600 or diagnostic6")
        path=Path(config.c4_qualification_manifest)
        try:
            manifest=json.loads(path.read_text())
            frozen_path=path.parent/manifest['frozen_file']
            eval_path=path.parent/manifest['evaluation_file']
            frozen=json.loads(frozen_path.read_text());evaluation=json.loads(eval_path.read_text())
            policy_path=Path(__file__).resolve().parents[1]/'ml/corroborated_policy.py'
            expected={'family':'base-preserving-compound-v1','connections_10s':100,'requests_10s':20}
            if (any(manifest.get(k)!=v for k,v in expected.items())
                    or digest(frozen_path)!=manifest['frozen_sha256']
                    or digest(eval_path)!=manifest['evaluation_sha256']
                    or digest(config.model_path)!=frozen['base_sha256']
                    or digest(policy_path)!=frozen['policy_sha256']
                    or frozen['connections_10s']!=100 or frozen['requests_10s']!=20
                    or evaluation.get('diagnostic_bars_passed') is not True
                    or evaluation.get('kind')!='fresh_offline_compound_policy_not_augmented_IF_or_enforcement'
                    or set(evaluation.get('gates',{}))!={'base_scores_and_flags_preserved','controlled_kernel_pressure','recall_20pct','precision_90pct','each_attack_detected','each_benign_flags_10pct','benign_nonregression_1pp','all_pairs','each_dow_pace_nonregression_1pp'}
                    or not all(v is True for v in evaluation['gates'].values())):
                raise ValueError('qualification provenance mismatch or failed offline gates')
        except (OSError,KeyError,TypeError,AttributeError,json.JSONDecodeError) as exc:
            raise ValueError('invalid qualification manifest') from exc
        self.base_sha256=frozen['base_sha256'];self.manifest_sha256=digest(path)
        class Scores:
            threshold=base.threshold
            def score_many(self,rows):return [r['_qualified_base_score'] for r in rows]
        self.policy=CorroboratedPolicy(Scores())

    def compose(self,features,score):
        return self.policy.score_many([{**features,'_qualified_base_score':score}])[0]

    def telemetry(self,decision,features):
        return dict(qual_policy='base-preserving-compound-v1',qual_base_sha256=self.base_sha256,
            qual_manifest_sha256=self.manifest_sha256,qual_threshold=decision.base_threshold,
            qual_base_flag=int(decision.base_anomaly),qual_kernel_flag=int(decision.kernel_anomaly),
            qual_combined_flag=int(decision.anomaly),qual_selection='compound' if decision.sensor_detail=='fresh' else 'base_fallback',
            qual_fallback_detail='' if decision.sensor_detail=='fresh' else features.get('sensor_detail','unavailable'))


async def loader_telemetry(state):
    """Fresh Redis publication is readiness evidence, never proof of a drop."""
    import asyncio,time
    from redis.exceptions import RedisError
    try:
        row=await asyncio.wait_for(state.r.hgetall('p20:xdp:drops'),.1)
        age=int(time.time()*1000)-int(row['updated_ms'])
        if age<0 or int(row['map_size'])<0 or int(row['total_dropped_pkts'])<0:
            raise ValueError('invalid loader counters')
        return dict(status='fresh' if age<=3000 else 'stale',age_ms=age,packet_enforcement_verified=False)
    except (RedisError,asyncio.TimeoutError,ValueError,KeyError,TypeError):
        return dict(status='unavailable',age_ms=None,packet_enforcement_verified=False)

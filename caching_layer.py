import json
import pickle
from datetime import datetime, timedelta
from typing import Any, Optional, Dict, List
from collections import defaultdict
import hashlib

class CacheStrategy:
    LRU = "lru"
    LFU = "lfu"
    TTL = "ttl"

class LocalCache:
    def __init__(self, max_size: int = 10000, strategy: str = CacheStrategy.LRU):
        self.cache: Dict[str, Any] = {}
        self.max_size = max_size
        self.strategy = strategy
        self.access_count: Dict[str, int] = defaultdict(int)
        self.access_time: Dict[str, datetime] = {}
        self.expiry: Dict[str, datetime] = {}
        
    def set(self, key: str, value: Any, ttl_seconds: int = 3600) -> bool:
        if len(self.cache) >= self.max_size and key not in self.cache:
            self._evict()
        
        self.cache[key] = value
        self.access_count[key] = 0
        self.access_time[key] = datetime.now()
        self.expiry[key] = datetime.now() + timedelta(seconds=ttl_seconds)
        return True
    
    def get(self, key: str) -> Optional[Any]:
        if key not in self.cache:
            return None
        
        if datetime.now() > self.expiry.get(key, datetime.now()):
            del self.cache[key]
            return None
        
        self.access_count[key] += 1
        self.access_time[key] = datetime.now()
        return self.cache[key]
    
    def delete(self, key: str) -> bool:
        if key in self.cache:
            del self.cache[key]
            self.access_count.pop(key, None)
            self.access_time.pop(key, None)
            self.expiry.pop(key, None)
            return True
        return False
    
    def clear(self):
        self.cache.clear()
        self.access_count.clear()
        self.access_time.clear()
        self.expiry.clear()
    
    def _evict(self):
        if self.strategy == CacheStrategy.LRU:
            lru_key = min(self.access_time.keys(), key=lambda k: self.access_time[k])
            self.delete(lru_key)
        elif self.strategy == CacheStrategy.LFU:
            lfu_key = min(self.access_count.keys(), key=lambda k: self.access_count[k])
            self.delete(lfu_key)
    
    def get_stats(self) -> Dict:
        return {
            'size': len(self.cache),
            'max_size': self.max_size,
            'strategy': self.strategy,
            'keys': list(self.cache.keys())[:10]
        }

class CachingLayer:
    def __init__(self, cache_type: str = "local", redis_url: str = None):
        self.cache_type = cache_type
        self.local_cache = LocalCache(max_size=10000, strategy=CacheStrategy.LRU)
        self.redis_client = None
        self.cache_hit_count = 0
        self.cache_miss_count = 0
        
        if cache_type == "redis" and redis_url:
            try:
                import redis
                self.redis_client = redis.from_url(redis_url)
            except:
                pass
    
    def cache_alerts(self, alerts: List[Dict], ttl_seconds: int = 3600) -> bool:
        cache_key = f"alerts:list:{hashlib.sha256(str(datetime.now().date()).encode()).hexdigest()[:16]}"
        cache_value = {
            'alerts': alerts,
            'cached_at': datetime.now().isoformat(),
            'count': len(alerts)
        }
        
        if self.redis_client:
            self.redis_client.setex(cache_key, ttl_seconds, json.dumps(cache_value))
        else:
            self.local_cache.set(cache_key, cache_value, ttl_seconds)
        
        return True
    
    def get_cached_alerts(self) -> Optional[List[Dict]]:
        cache_key = f"alerts:list:{hashlib.sha256(str(datetime.now().date()).encode()).hexdigest()[:16]}"
        
        if self.redis_client:
            cached = self.redis_client.get(cache_key)
            if cached:
                self.cache_hit_count += 1
                data = json.loads(cached)
                return data.get('alerts', [])
        else:
            cached = self.local_cache.get(cache_key)
            if cached:
                self.cache_hit_count += 1
                return cached.get('alerts', [])
        
        self.cache_miss_count += 1
        return None
    
    def cache_threat_intel(self, indicator_type: str, indicators: List[Dict], ttl_seconds: int = 86400) -> bool:
        cache_key = f"threat_intel:{indicator_type}"
        cache_value = {
            'indicators': indicators,
            'type': indicator_type,
            'cached_at': datetime.now().isoformat(),
            'count': len(indicators)
        }
        
        if self.redis_client:
            self.redis_client.setex(cache_key, ttl_seconds, json.dumps(cache_value))
        else:
            self.local_cache.set(cache_key, cache_value, ttl_seconds)
        
        return True
    
    def get_cached_threat_intel(self, indicator_type: str) -> Optional[List[Dict]]:
        cache_key = f"threat_intel:{indicator_type}"
        
        if self.redis_client:
            cached = self.redis_client.get(cache_key)
            if cached:
                self.cache_hit_count += 1
                data = json.loads(cached)
                return data.get('indicators', [])
        else:
            cached = self.local_cache.get(cache_key)
            if cached:
                self.cache_hit_count += 1
                return cached.get('indicators', [])
        
        self.cache_miss_count += 1
        return None
    
    def cache_user_profile(self, user_id: str, profile_data: Dict, ttl_seconds: int = 7200) -> bool:
        cache_key = f"user:profile:{user_id}"
        
        if self.redis_client:
            self.redis_client.setex(cache_key, ttl_seconds, json.dumps(profile_data))
        else:
            self.local_cache.set(cache_key, profile_data, ttl_seconds)
        
        return True
    
    def get_cached_user_profile(self, user_id: str) -> Optional[Dict]:
        cache_key = f"user:profile:{user_id}"
        
        if self.redis_client:
            cached = self.redis_client.get(cache_key)
            if cached:
                self.cache_hit_count += 1
                return json.loads(cached)
        else:
            cached = self.local_cache.get(cache_key)
            if cached:
                self.cache_hit_count += 1
                return cached
        
        self.cache_miss_count += 1
        return None
    
    def cache_rule_results(self, rule_id: str, results: Dict, ttl_seconds: int = 1800) -> bool:
        cache_key = f"rule:results:{rule_id}"
        
        if self.redis_client:
            self.redis_client.setex(cache_key, ttl_seconds, json.dumps(results))
        else:
            self.local_cache.set(cache_key, results, ttl_seconds)
        
        return True
    
    def get_cached_rule_results(self, rule_id: str) -> Optional[Dict]:
        cache_key = f"rule:results:{rule_id}"
        
        if self.redis_client:
            cached = self.redis_client.get(cache_key)
            if cached:
                self.cache_hit_count += 1
                return json.loads(cached)
        else:
            cached = self.local_cache.get(cache_key)
            if cached:
                self.cache_hit_count += 1
                return cached
        
        self.cache_miss_count += 1
        return None
    
    def cache_query_result(self, query_hash: str, result: Any, ttl_seconds: int = 900) -> bool:
        cache_key = f"query:{query_hash}"
        
        if self.redis_client:
            self.redis_client.setex(cache_key, ttl_seconds, pickle.dumps(result))
        else:
            self.local_cache.set(cache_key, result, ttl_seconds)
        
        return True
    
    def get_cached_query_result(self, query_hash: str) -> Optional[Any]:
        cache_key = f"query:{query_hash}"
        
        if self.redis_client:
            cached = self.redis_client.get(cache_key)
            if cached:
                self.cache_hit_count += 1
                return pickle.loads(cached)
        else:
            cached = self.local_cache.get(cache_key)
            if cached:
                self.cache_hit_count += 1
                return cached
        
        self.cache_miss_count += 1
        return None
    
    def invalidate_cache_pattern(self, pattern: str) -> int:
        if self.redis_client:
            keys = self.redis_client.keys(pattern)
            if keys:
                return self.redis_client.delete(*keys)
        else:
            count = 0
            for key in list(self.local_cache.cache.keys()):
                if pattern in key:
                    self.local_cache.delete(key)
                    count += 1
            return count
        
        return 0
    
    def get_cache_stats(self) -> Dict:
        hit_rate = (self.cache_hit_count / (self.cache_hit_count + self.cache_miss_count * 100)) if (self.cache_hit_count + self.cache_miss_count) > 0 else 0
        
        stats = {
            'cache_type': self.cache_type,
            'hits': self.cache_hit_count,
            'misses': self.cache_miss_count,
            'hit_rate': hit_rate,
            'local_cache_stats': self.local_cache.get_stats() if not self.redis_client else {}
        }
        
        if self.redis_client:
            try:
                redis_info = self.redis_client.info()
                stats['redis_memory_used'] = redis_info.get('used_memory_human')
                stats['redis_connected_clients'] = redis_info.get('connected_clients')
            except:
                pass
        
        return stats
    
    def clear_all_cache(self) -> bool:
        if self.redis_client:
            try:
                self.redis_client.flushdb()
                return True
            except:
                return False
        else:
            self.local_cache.clear()
            return True

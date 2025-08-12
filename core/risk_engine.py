# core/risk_engine.py
import sqlite3
from dataclasses import dataclass

@dataclass
class ScanResult:
    score: float
    level: str
    threats: list

class RiskEngine:
    def __init__(self):
        self.weights = {'low': 0.1, 'medium': 0.4, 'high': 0.7, 'critical': 1.0}
    
    def calculate(self, found_threats: list) -> ScanResult:
        conn = sqlite3.connect('pdnguard.db')
        c = conn.cursor()
        
        total = 0.0
        details = []
        
        for threat_code in found_threats:
            c.execute("SELECT level, description, solution FROM threats WHERE code=?", (threat_code,))
            result = c.fetchone()
            if result:
                level, desc, solution = result
                weight = self.weights.get(level, 0)
                total += weight
                details.append({
                    'code': threat_code,
                    'description': desc,
                    'level': level,
                    'solution': solution
                })
        
        risk_level = self._determine_level(total)
        return ScanResult(
            score=round(total, 2),
            level=risk_level,
            threats=details
        )
    
    def _determine_level(self, score: float) -> str:
        if score >= 3.0: return "Критический"
        elif score >= 1.5: return "Высокий"
        elif score >= 0.5: return "Средний"
        return "Низкий"
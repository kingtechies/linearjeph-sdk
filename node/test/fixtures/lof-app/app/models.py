from django.db import models

class Payment(models.Model):
    amount = models.FloatField()
    note = models.TextField()

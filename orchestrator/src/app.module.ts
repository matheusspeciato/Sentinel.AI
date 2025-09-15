
import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { AppController } from './app.controller';
import { AppService } from './app.service';
import { RiskEngine } from './risk-engine.service';
import { AIAdvisor } from './ai-advisor.service';
import { Asset, Finding } from './entities';

@Module({
  imports: [
    TypeOrmModule.forRoot({
      type: 'sqlite',
      database: ':memory:',
      entities: [Asset, Finding],
      synchronize: true,
      logging: false,
    }),
    TypeOrmModule.forFeature([Asset, Finding]),
  ],
  controllers: [AppController],
  providers: [AppService, RiskEngine, AIAdvisor],
})
export class AppModule {}

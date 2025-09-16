import { Entity, Column, PrimaryGeneratedColumn } from 'typeorm';

@Entity()
export class Finding {
  @PrimaryGeneratedColumn()
  id: number;

  @Column()
  description: string;

  @Column({ nullable: true })
  severity: string;

  @Column({ nullable: true })
  scanner: string;

  @Column({ nullable: true })
  asset_id: number;

  @Column({ type: 'text', nullable: true })
  details: string;

  @Column({ type: 'text', nullable: true })
  recommendation: string;

  @Column({ type: 'datetime', default: () => 'CURRENT_TIMESTAMP' })
  created_at: Date;
}
